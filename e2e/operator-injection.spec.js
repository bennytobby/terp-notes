// Nobody may slip MongoDB operators into a filter (GHSA-25v4-hrwm-qj9f is the Mongoose version
// of this bug). Before the fix, `fileHash: { $ne: null }` made /api/confirm-upload return another
// user's file record, held files included, as a "duplicate". The guard runs before every route,
// sign-in included, so these requests are refused before any database query and need no fixtures.
const { expect, test } = require("@playwright/test");

const refused = "Field names can't start with $.";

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
