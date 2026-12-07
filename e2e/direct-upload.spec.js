// Desktop uploads go straight to S3 and are then confirmed. They must get the same treatment as
// every other note: study buddy index, confidential scan, school. Also checks that every signed-in
// page links to the study buddy, and that imports are held to the upload form's class details.
// Needs MongoDB and an S3-compatible store (CI runs S3Mock and sets AWS_S3_ENDPOINT).
const { expect, test } = require("@playwright/test");
const { CreateBucketCommand, HeadObjectCommand } = require("@aws-sdk/client-s3");
const crypto = require("node:crypto");
const { createTestS3Client, needsDb, seedUser, signIn, withDb } = require("./helpers");

test.skip(needsDb || !process.env.AWS_S3_ENDPOINT, "needs MongoDB and an S3 endpoint");

const s3 = createTestS3Client();
const bucket = process.env.AWS_S3_BUCKET || "terpnotes-e2e";
const user = { userid: "e2e_direct", firstname: "Dee", lastname: "Rect", email: "e2e_direct@terpmail.umd.edu" };

test.beforeAll(async () => {
    await s3.send(new CreateBucketCommand({ Bucket: bucket })).catch(() => {});
    await withDb(async (db) => {
        await db.collection("files").deleteMany({ uploadedBy: user.userid });
        await db.collection("noteTexts").deleteMany({ classCode: "CMSC216" });
    });
});

const sha256 = (body) => crypto.createHash("sha256").update(body).digest("hex");
const details = { classCode: "CMSC216", professor: "Test Professor", semester: "Fall", year: "2026", category: "Lecture Notes" };

/** Gets a signed URL and PUTs the bytes to S3, without confirming. */
async function putOnly(page, name, text, type = "text/plain") {
    const body = Buffer.from(text);
    const signed = await (await page.request.post("/api/get-upload-url", { data: { filename: name, filetype: type, filesize: body.length } })).json();
    expect((await page.request.put(signed.uploadUrl, { data: body, headers: { "Content-Type": type } })).ok()).toBe(true);
    return { s3Key: signed.s3Key, body };
}

function confirm(page, s3Key, name, body, extra = {}) {
    return page.request.post("/api/confirm-upload", {
        // s3Url is sent the way the old dashboard did; the server must ignore it.
        data: { s3Key, s3Url: `https://${bucket}.s3.us-east-1.amazonaws.com/${s3Key}`, filename: name, filetype: "text/plain", filesize: body.length, fileHash: sha256(body), ...details, ...extra },
    });
}

async function objectExists(key) {
    return s3.send(new HeadObjectCommand({ Bucket: bucket, Key: key })).then(() => true, () => false);
}

/** What the dashboard does: the browser PUTs the file to S3, then confirms it. */
async function directUpload(page, name, text, type = "text/plain") {
    const body = Buffer.isBuffer(text) ? text : Buffer.from(text);
    const signed = await page.request.post("/api/get-upload-url", {
        data: { filename: name, filetype: type, filesize: body.length },
    });
    expect(signed.ok()).toBe(true);
    const { uploadUrl, s3Key, s3Url } = await signed.json();
    expect(s3Key).toMatch(/^\d+_[a-z0-9]*_/);
    expect(s3Key.endsWith(`_${name}`)).toBe(true);
    const url = new URL(uploadUrl);
    expect(decodeURIComponent(url.pathname)).toBe(`/${bucket}/${s3Key}`);
    expect(url.searchParams.get("X-Amz-Expires")).toBe("300");
    expect(url.searchParams.get("x-amz-acl")).toBe("private");
    expect(url.searchParams.get("X-Amz-SignedHeaders").split(";")).toContain("content-type");
    expect(s3Url).toBe(`https://${bucket}.s3.us-east-1.amazonaws.com/${s3Key}`);
    const put = await page.request.put(uploadUrl, { data: body, headers: { "Content-Type": type } });
    expect(put.ok()).toBe(true);
    const res = await page.request.post("/api/confirm-upload", {
        data: {
            s3Key,
            s3Url,
            filename: name,
            filetype: type,
            filesize: body.length,
            fileHash: crypto.createHash("sha256").update(body).digest("hex"),
            classCode: "CMSC216",
            professor: "Test Professor",
            semester: "Fall",
            year: "2026",
            category: "Lecture Notes",
            description: "e2e direct upload",
        },
    });
    expect(res.ok()).toBeTruthy();
    return res.json();
}

test("a direct upload is indexed for the study buddy, scanned and tagged with the school", async ({ page }) => {
    const password = await seedUser(user);
    await signIn(page, user.userid, password);

    const content = `Pointers ${Date.now()}\nA pointer stores a memory address. Dereferencing reads the value at that address.`;
    const result = await directUpload(page, "pointers.txt", content);
    expect(result.success).toBe(true);
    expect(result.held).toBe(false);

    const file = await withDb((db) => db.collection("files").findOne({ uploadedBy: user.userid, originalName: "pointers.txt" }));
    expect(file.school).toBe("umd");
    expect(file.s3Url).toBe(`https://${bucket}.s3.us-east-1.amazonaws.com/${file.filename}`);
    const downloaded = await page.request.get(`/download/${encodeURIComponent(file.filename)}`);
    expect(downloaded.status()).toBe(200);
    expect(downloaded.headers()["content-type"]).toMatch(/^text\/plain/);
    expect(await downloaded.text()).toBe(content);
    expect(file.confidentialScan.status).toBe("clean");
    const indexed = await withDb((db) => db.collection("noteTexts").findOne({ fileId: String(file._id) }));
    expect(indexed.chunks.join(" ")).toContain("memory address");

    // And it shows up as a course in the study buddy (old /study links open the panel).
    await page.goto("/study");
    await expect(page.getByLabel("Study Buddy course").locator("option", { hasText: "CMSC216" })).toHaveCount(1);
});

test("confirming an upload key you weren't issued is refused and leaves the object in place", async ({ page, browser }) => {
    const other = { userid: "e2e_direct_other", firstname: "Oth", lastname: "Er", email: "e2e_direct_other@terpmail.umd.edu" };
    await withDb((db) => db.collection("files").deleteMany({ uploadedBy: other.userid }));
    const otherPage = await (await browser.newContext()).newPage();
    await signIn(otherPage, other.userid, await seedUser(other));
    await signIn(page, user.userid, await seedUser(user));

    // The other student's confirmed note, and one they've PUT but not confirmed yet.
    const stamp = Date.now();
    const theirs = `Their notes ${stamp}\nHeap allocation with malloc and free.`;
    await directUpload(otherPage, "theirs.txt", theirs);
    const theirFile = await withDb((db) => db.collection("files").findOne({ uploadedBy: other.userid, originalName: "theirs.txt" }));
    const pending = await putOnly(otherPage, "pending.txt", `Pending ${stamp}`);

    // (1) The duplicate path: their real hash and class details, plus their key. Must not delete it.
    const dup = await confirm(page, theirFile.filename, "theirs.txt", Buffer.from(theirs));
    expect(dup.status()).toBe(403);
    expect(await objectExists(theirFile.filename)).toBe(true);
    const dupPending = await confirm(page, pending.s3Key, "pending.txt", pending.body);
    expect(dupPending.status()).toBe(403);
    expect(await objectExists(pending.s3Key)).toBe(true);

    // (2) The new-record path: a fresh class, so no duplicate. Must not create a record on their bytes.
    for (const key of [theirFile.filename, pending.s3Key]) {
        const res = await confirm(page, key, "grab.txt", Buffer.from(theirs), { classCode: "CMSC330" });
        expect(res.status()).toBe(403);
        expect(await objectExists(key)).toBe(true);
    }
    expect(await withDb((db) => db.collection("files").countDocuments({ uploadedBy: user.userid, filename: { $in: [theirFile.filename, pending.s3Key] } }))).toBe(0);

    // A key can be confirmed once, by the user it was issued to; the client's s3Url is ignored.
    const mine = await putOnly(page, "mine.txt", `Mine ${stamp}`);
    expect((await confirm(page, mine.s3Key, "mine.txt", mine.body, { s3Url: "https://evil.example/x" })).ok()).toBe(true);
    const saved = await withDb((db) => db.collection("files").findOne({ filename: mine.s3Key }));
    expect(saved.uploadedBy).toBe(user.userid);
    expect(saved.s3Url).toBe(`https://${bucket}.s3.us-east-1.amazonaws.com/${mine.s3Key}`);
    expect((await confirm(page, mine.s3Key, "mine.txt", mine.body, { classCode: "CMSC330" })).status()).toBe(403);

    // A hash that doesn't match the uploaded bytes can't borrow another file's record: refused,
    // and only the caller's own upload is cleaned up.
    const liar = await putOnly(page, "liar.txt", `Not their notes ${stamp}`);
    const lie = await confirm(page, liar.s3Key, "liar.txt", liar.body, { fileHash: theirFile.fileHash, classCode: "CMSC330" });
    expect(lie.status()).toBe(400);
    expect(await objectExists(liar.s3Key)).toBe(false);
    expect(await objectExists(theirFile.filename)).toBe(true);
    expect(await withDb((db) => db.collection("files").countDocuments({ uploadedBy: user.userid, fileHash: theirFile.fileHash }))).toBe(0);

    // The other student can still confirm their own pending upload.
    expect((await confirm(otherPage, pending.s3Key, "pending.txt", pending.body)).ok()).toBe(true);
    await otherPage.context().close();
});

test("when a good and a bad confirm race for one key, only the winner acts and no record points at missing bytes", async ({ page }) => {
    await signIn(page, user.userid, await seedUser(user));
    for (let round = 0; round < 6; round++) {
        const name = `race-${round}.txt`;
        const up = await putOnly(page, name, `Race ${round} ${Date.now()}`);
        const [good, bad] = await Promise.all([
            confirm(page, up.s3Key, name, up.body, { classCode: "CMSC330" }),
            confirm(page, up.s3Key, name, up.body, { classCode: "CMSC330", fileHash: sha256(Buffer.from(`wrong ${round}`)) }),
        ]);
        const record = await withDb((db) => db.collection("files").findOne({ filename: up.s3Key }));
        const exists = await objectExists(up.s3Key);
        // Exactly one request holds the claim; the other is refused without touching S3.
        expect([good.status(), bad.status()].filter((s) => s === 403)).toHaveLength(1);
        if (good.ok()) {
            expect(bad.status()).toBe(403);
            expect(record).not.toBeNull();
            expect(exists).toBe(true);
        } else {
            expect(good.status()).toBe(403);
            expect(bad.status()).toBe(400);
            expect(record).toBeNull();
            expect(exists).toBe(false);
        }
    }
});

test("a PDF upload is read and indexed (PDF reading must not need native modules)", async ({ page }) => {
    const password = await seedUser(user);
    await signIn(page, user.userid, password);
    const pdf = require("node:fs").readFileSync(require("node:path").join(__dirname, "..", "test", "fixtures", "stack-notes.pdf"));
    const result = await directUpload(page, "stack-notes.pdf", pdf, "application/pdf");
    expect(result.success).toBe(true);
    const file = await withDb((db) => db.collection("files").findOne({ uploadedBy: user.userid, mimetype: "application/pdf" }, { sort: { uploadDate: -1 } }));
    expect(file.confidentialScan.status).toBe("clean");
    const indexed = await withDb((db) => db.collection("noteTexts").findOne({ fileHash: file.fileHash }));
    expect(indexed.chunks.join(" ")).toContain("last-in first-out");
});

test("a direct upload with an ID roster is held for review", async ({ page }) => {
    const password = await seedUser(user);
    await signIn(page, user.userid, password);
    const roster = `Roster ${Date.now()}\nName, UID\nA, 117000001\nB, 117000002\nC, 117000003\nD, 117000004`;
    const result = await directUpload(page, "roster.txt", roster);
    expect(result.held).toBe(true);
    const file = await withDb((db) => db.collection("files").findOne({ uploadedBy: user.userid, originalName: "roster.txt" }));
    expect(file.quarantined).toBe(true);
});

test("the study buddy opens on every signed-in page, and settings holds profile, integrations and AI apps", async ({ page }) => {
    const password = await seedUser(user);
    await signIn(page, user.userid, password);
    const panel = page.getByRole("dialog", { name: "Study Buddy" });
    // Old addresses still work and land on the matching settings tab.
    for (const [old, now] of [["/profile", "/settings"], ["/integrations", "/settings/apps"], ["/ai-access", "/settings/ai"]]) {
        await page.goto(old);
        await expect(page).toHaveURL(new RegExp(`${now}$`));
        await expect(page.getByRole("heading", { level: 1, name: "Settings" })).toBeVisible();
        // The buddy opens over the page instead of navigating away from it.
        await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Study Buddy" }).click();
        await expect(panel).toBeVisible();
        await expect(page).toHaveURL(new RegExp(`${now}$`));
        await panel.getByRole("button", { name: "Close Study Buddy" }).click();
        await expect(panel).toBeHidden();
    }
    await page.getByRole("navigation", { name: "Settings" }).getByRole("link", { name: "Integrations" }).click();
    await expect(page).toHaveURL(/\/settings\/apps$/);

    // The panel stays open, with its chat, when moving to another page.
    await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Study Buddy" }).click();
    await expect(panel).toBeVisible();
    await page.goto("/dashboard");
    await expect(panel).toBeVisible();
    await panel.getByRole("button", { name: "Close Study Buddy" }).click();

    // A link can no longer delete a file: deleting is POST-only.
    expect((await page.request.get("/delete/anything.txt")).status()).toBe(404);
});

test("a student keeps their courses in the sidebar", async ({ page }) => {
    const password = await seedUser(user);
    await signIn(page, user.userid, password);
    const add = page.getByLabel("Add a course to My courses");
    await add.fill("cmsc216");
    await add.press("Enter");
    const link = page.locator('#sideCourses .tn-side-course[data-course-link="CMSC216"]');
    await expect(link).toBeVisible();
    await add.fill("not a course");
    await add.press("Enter");
    await expect(page.locator("#sideAddError")).toHaveText("Pick a course from the list, or type a code like CMSC330.");
    // UMD courses are suggested by code or by name; picking one adds it.
    await add.fill("operating systems");
    await page.locator("#sideCourseList").getByRole("option", { name: /CMSC412/ }).click();
    await expect(page.locator('#sideCourses [data-course-link="CMSC412"]')).toBeVisible();
    await expect(add).toHaveValue("");
    // It is saved to the account, so it is still there after a reload, and opens that course's notes.
    await page.reload();
    await link.click();
    await expect(page).toHaveURL(/course=CMSC216/);
    await page.getByRole("button", { name: "Remove CMSC216 from My courses" }).click();
    await expect(link).toHaveCount(0);
    expect((await page.request.post("/api/courses/pin", { data: { classCode: "nope!" } })).status()).toBe(400);
});

test("on a phone, the bottom tabs open sheets from the bottom, not the side drawer", async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    const password = await seedUser(user);
    await signIn(page, user.userid, password);
    const tabs = page.getByRole("navigation", { name: "Quick" });
    const drawer = page.locator("#tnSide");

    // Courses: a sheet anchored to the bottom edge; the left drawer stays shut.
    await tabs.getByRole("button", { name: "Courses" }).click();
    const sheet = page.getByRole("dialog", { name: "My courses" });
    await expect(sheet).toBeVisible();
    await expect(drawer).toBeHidden();
    await expect.poll(async () => { const b = await sheet.boundingBox(); return Math.round(b.y + b.height); }).toBe(844);
    await sheet.getByLabel("Add a course").fill("cmsc351");
    await sheet.getByRole("button", { name: "Add" }).click();
    await expect(sheet.getByRole("link", { name: "CMSC351" })).toBeVisible();
    await sheet.getByRole("button", { name: "Remove CMSC351 from My courses" }).click();
    await expect(sheet.getByRole("link", { name: "CMSC351" })).toHaveCount(0);
    await sheet.getByRole("button", { name: "Close My courses" }).click();
    await expect(sheet).toBeHidden();

    // Buddy: also from the bottom, leaving the page visible above it.
    await tabs.getByRole("link", { name: "Buddy" }).click();
    const buddy = page.getByRole("dialog", { name: "Study Buddy" });
    await expect(buddy).toBeVisible();
    await expect(drawer).toBeHidden();
    await expect.poll(async () => { const b = await buddy.boundingBox(); return [Math.round(b.y + b.height), b.y > 40]; }).toEqual([844, true]);
    await buddy.getByRole("button", { name: "Close Study Buddy" }).click();

    // The menu button, top left, is what opens the drawer from the left.
    await page.getByRole("button", { name: "Open menu" }).click();
    await expect(drawer).toBeVisible();
});

test("imports need the same class details as an upload, and course look-ups work", async ({ page }) => {
    const password = await seedUser(user);
    await signIn(page, user.userid, password);

    const bad = await page.request.post("/api/integrations/notion/import", {
        data: { sourceId: "x", options: { classCode: "intro", semester: "", year: "", category: "" } },
    });
    expect(bad.status()).toBe(400);
    const body = await bad.json();
    expect(Object.keys(body.fields).sort()).toEqual(["category", "classCode", "professor", "semester", "year"]);

    const suggest = await (await page.request.get("/api/course-suggest?q=cmsc33")).json();
    expect(suggest.courses[0].id).toBe("CMSC330");
    const course = await (await page.request.get("/api/course-suggest/CMSC330")).json();
    expect(course.name).toContain("Programming Languages");
    expect(course.professors.length).toBeGreaterThan(0);
});
