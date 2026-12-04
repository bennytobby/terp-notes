// A course with lots of long, code-heavy notes (like CMSC216) must still get a cheat sheet,
// practice exam and quiz. e2e/mock-llm.js refuses requests over 8K tokens, as Groq does.
// The notes live in their own course so other specs' CMSC216 fixtures (mcp.spec.js seeds
// pointers.txt) can't become source [1] and change what the mock echoes back.
const { expect, test } = require("@playwright/test");
const { seedUser, signIn, withDb } = require("./helpers");
const { indexFile } = require("../utils/study-buddy");

const course = "LNOTE216";
const fixtureFile = (i) => `e2e-long-notes-cmsc216-${i}.txt`;
const student = { userid: "e2e_long_notes", firstname: "Lo", lastname: "Ng", email: "e2e_long_notes@terpmail.umd.edu" };

test.beforeAll(async () => {
    await withDb(async (db) => {
        await db.collection("studyUsage").deleteMany({ userid: student.userid });
        // Only this fixture's own records, so other specs' data is left alone.
        const ours = Array.from({ length: 20 }, (_, i) => fixtureFile(i));
        await db.collection("files").deleteMany({ filename: { $in: ours } });
        await db.collection("noteTexts").deleteMany({ filename: { $in: ours } });
        for (let i = 0; i < 20; i++) {
            const file = { classCode: course, originalName: `lecture-${i}.c.txt`, filename: fixtureFile(i), school: "umd", uploadedBy: student.userid, category: "Lecture Notes", uploadDate: new Date() };
            const { insertedId } = await db.collection("files").insertOne(file);
            const code = `int *p = malloc(sizeof(int) * ${i}); if (p == NULL) { perror("malloc"); exit(1); } p[0] = ${i}; free(p); `;
            await indexFile(db, { ...file, _id: insertedId }, `Lecture ${i}: pointers, malloc and the C preprocessor. ${code.repeat(14)}`);
        }
    });
});

test("a course with long notes gets a cheat sheet, practice exam and quiz", async ({ page }) => {
    const pw = await seedUser(student);
    await signIn(page, student.userid, pw);
    await page.goto("/dashboard?buddy=open");
    const panel = page.getByRole("dialog", { name: "Study Buddy" });
    await expect(panel).toBeVisible();
    await panel.getByLabel("Study Buddy course").selectOption(course);

    await panel.getByRole("button", { name: "Cheat sheet" }).click();
    const sheet = panel.locator(".msg.buddy").last();
    await expect(sheet).toContainText("mock cheat sheet from lecture-");
    await expect(sheet.getByRole("button", { name: "Download cheat sheet" })).toBeVisible();

    await panel.getByRole("button", { name: "Practice exam", exact: true }).click();
    const exam = panel.locator(".msg.buddy").last();
    await expect(exam).toContainText("mock exam from lecture-");
    await expect(exam.getByText("Trace two pushes followed by a pop.")).toBeVisible();

    await panel.getByRole("button", { name: "Quiz me" }).click();
    const quiz = panel.locator(".msg.buddy").last();
    await expect(quiz).toContainText("mock quiz from lecture-");
    await expect(panel).not.toContainText("having trouble");
    await page.screenshot({ path: test.info().outputPath("long-notes-buddy.png") });
});
