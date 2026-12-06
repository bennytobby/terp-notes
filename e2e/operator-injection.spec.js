// A signed-in user must not be able to slip MongoDB operators into a filter (GHSA-25v4-hrwm-qj9f
// is the Mongoose version of this bug). Before the fix, `fileHash: { $ne: null }` made
// /api/confirm-upload return another user's held file record as a "duplicate".
// Needs MongoDB only: the request is refused before S3 is touched.
const { expect, test } = require("@playwright/test");
const { needsDb, seedUser, signIn, withDb } = require("./helpers");

test.skip(needsDb, "needs MongoDB");

const course = "OPINJ101";
const user = { userid: "e2e_opinj", firstname: "Oscar", lastname: "Pinj", email: "e2e_opinj@terpmail.umd.edu" };
const held = {
    filename: "opinj_held_secret.pdf",
    originalName: "held secret.pdf",
    fileHash: "a".repeat(64),
    classCode: course,
    semester: "Fall",
    year: "2026",
    professor: "Nobody",
    uploadedBy: "e2e_opinj_victim",
    quarantined: true,
    uploadDate: new Date(),
};

test.beforeAll(async () => {
    await withDb(async (db) => {
        await db.collection("files").deleteMany({ classCode: course });
        await db.collection("files").insertOne({ ...held });
    });
});

test.afterAll(async () => {
    await withDb((db) => db.collection("files").deleteMany({ classCode: course }));
});

test("operator keys in a body or query are refused before any route runs", async ({ page }) => {
    const password = await seedUser(user);
    await signIn(page, user.userid, password);

    const confirm = await page.request.post("/api/confirm-upload", {
        data: {
            s3Key: "1_x_probe.pdf",
            s3Url: "https://example.invalid/1_x_probe.pdf",
            filename: "probe.pdf",
            filetype: "application/pdf",
            filesize: 10,
            fileHash: { $ne: null },
            classCode: course,
            semester: "Fall",
            year: "2026",
            professor: "Nobody",
            category: "Notes",
            description: "probe",
        },
    });
    expect(confirm.status()).toBe(400);
    const text = await confirm.text();
    expect(text).not.toContain(held.filename);
    expect(text).toContain("can't start with $");

    const edit = await page.request.post("/edit-file", {
        data: { filename: { $regex: "^opinj" }, classCode: course, professor: "x", semester: "Fall", year: "2026", category: "Notes", description: "x" },
    });
    expect(edit.status()).toBe(400);

    const query = await page.request.get("/api/umd/courses?q[$ne]=x");
    expect(query.status()).toBe(400);

    // The record is untouched and ordinary requests still work.
    await withDb(async (db) => {
        const doc = await db.collection("files").findOne({ filename: held.filename });
        expect(doc.description).toBeUndefined();
        expect(await db.collection("files").countDocuments({ classCode: course })).toBe(1);
    });
    const dashboard = await page.goto("/dashboard");
    expect(dashboard.status()).toBe(200);
});

test("a login with an operator for the password is refused", async ({ request }) => {
    const res = await request.post("/loginSubmit", {
        data: { userid: user.userid, password: { $ne: null } },
    });
    expect(res.status()).toBe(400);
});
