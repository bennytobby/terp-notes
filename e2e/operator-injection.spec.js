// Nobody may slip MongoDB operators into a filter (GHSA-25v4-hrwm-qj9f is the Mongoose version
// of this bug). Before the fix, a signed-in student who sent `fileHash: { $ne: null }` to
// /api/confirm-upload got another student's held file reused as theirs: a new record they own,
// pointing at the other student's stored file. The first test proves that path is closed; the rest
// show the guard runs before every route, sign-in included. Before/after results:
// docs/proof/2026-12-06-operator-injection.md.
const { expect, test } = require("@playwright/test");
const { seedUser, signIn, withDb } = require("./helpers");

const refused = "Field names can't start with $.";

const course = "OPINJ101";
const victim = { userid: "e2e_opinj_owner", firstname: "Vic", lastname: "Tim", email: "e2e_opinj_owner@terpmail.umd.edu" };
const attacker = { userid: "e2e_opinj", firstname: "Oscar", lastname: "Pinj", email: "e2e_opinj@terpmail.umd.edu" };
const heldFile = {
    filename: "1_opinj_owner_held-roster.pdf",
    originalName: "held-roster.pdf",
    fileHash: "b".repeat(64),
    mimetype: "application/pdf",
    classCode: course,
    major: "OPINJ",
    semester: "Fall",
    year: "2026",
    professor: "Owner",
    category: "Notes",
    uploadedBy: victim.userid,
    uploadDate: new Date(),
    virusScanStatus: "clean",
    confidentialScan: { status: "done", level: "high", findings: [], reviewed: false },
    quarantined: true,
    school: "umd",
};

async function clearFixtures() {
    await withDb(async (db) => {
        await db.collection("files").deleteMany({ $or: [{ classCode: { $in: [course, "OPINJ102"] } }, { uploadedBy: attacker.userid }] });
        await db.collection("noteTexts").deleteMany({ classCode: { $in: [course, "OPINJ102"] } });
    });
}

test.describe("cross-user upload confirmation", () => {
    test.beforeAll(async () => {
        await seedUser(victim);
        await clearFixtures();
        await withDb((db) => db.collection("files").insertOne({ ...heldFile }));
    });
    test.afterAll(clearFixtures);

    test("a signed-in student can't take over another student's held file with $ne", async ({ page }) => {
        const password = await seedUser(attacker);
        await signIn(page, attacker.userid, password);

        // Different class details from the held file, so the route takes its "same content,
        // different class" branch and, before the fix, reused whatever the filter matched.
        const res = await page.request.post("/api/confirm-upload", {
            data: {
                s3Key: "1_opinj_probe.pdf",
                s3Url: "https://example.invalid/1_opinj_probe.pdf",
                filename: "probe.pdf",
                filetype: "application/pdf",
                filesize: 10,
                fileHash: { $ne: null },
                classCode: "OPINJ102",
                semester: "Spring",
                year: "2026",
                professor: "Attacker",
                category: "Notes",
                description: "probe",
            },
        });
        const text = await res.text();
        console.log(`confirm-upload as ${attacker.userid}: ${res.status()} ${text.slice(0, 300)}`);
        const taken = await withDb((db) => db.collection("files").find({ uploadedBy: attacker.userid }).toArray());
        console.log(`records owned by ${attacker.userid}: ${JSON.stringify(taken.map((f) => ({ filename: f.filename, quarantined: f.quarantined })))}`);
        const pointingAtHeld = await withDb((db) => db.collection("files").countDocuments({ filename: heldFile.filename }));

        expect(res.status()).toBe(400);
        expect(JSON.parse(text)).toEqual({ error: refused });
        expect(text).not.toContain(heldFile.filename);
        expect(taken).toEqual([]);
        expect(pointingAtHeld).toBe(1);
    });
});

async function expectRefused(response) {
    expect(response.status()).toBe(400);
    const body = await response.json();
    expect(body).toEqual({ error: refused });
}

test("an operator in an upload confirmation is refused before the route runs", async ({ request }) => {
    const res = await request.post("/api/confirm-upload", {
        data: {
            s3Key: "1_x_probe.pdf",
            s3Url: "https://example.invalid/1_x_probe.pdf",
            filename: "probe.pdf",
            filetype: "application/pdf",
            filesize: 10,
            fileHash: { $ne: null },
            classCode: "OPINJ101",
            semester: "Fall",
            year: "2026",
            professor: "Nobody",
            category: "Notes",
            description: "probe",
        },
    });
    await expectRefused(res);
});

test("operators nested anywhere in a body are refused, including internal ones", async ({ request }) => {
    await expectRefused(await request.post("/edit-file", {
        data: { filename: { $regex: "^a" }, classCode: "OPINJ101", professor: "x", semester: "Fall", year: "2026", category: "Notes", description: "x" },
    }));
    await expectRefused(await request.post("/bulk-download", {
        data: { filenames: ["a.pdf", { $_internalSchemaXor: [{ $alwaysFalse: 1 }, { uploadedBy: { $ne: null } }] }] },
    }));
});

test("an operator in a query string is refused", async ({ request }) => {
    await expectRefused(await request.get("/api/umd/courses?q[$ne]=x"));
});

test("a login with an operator for the password is refused", async ({ request }) => {
    await expectRefused(await request.post("/loginSubmit", {
        data: { userid: "e2e_opinj", password: { $ne: null } },
    }));
});

test("ordinary requests with $ inside values still reach their routes", async ({ request }) => {
    // Not signed in, so the route's own sign-in check answers, not the guard.
    const res = await request.post("/api/confirm-upload", { data: { description: "costs $5" } });
    expect(res.status()).toBe(401);
    const home = await request.get("/?q=%245");
    expect(home.status()).toBe(200);
});
