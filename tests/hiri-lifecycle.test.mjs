import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

import { verifyExportPackage } from "../app/hiri.ts";

test("verifies the lifecycle-aware St. George sample", async () => {
  const packageUrl = new URL(
    "../examples/st-george-buffalo.hiri-package.json",
    import.meta.url,
  );
  const pkg = JSON.parse(await readFile(packageUrl, "utf8"));
  const directory = await verifyExportPackage(pkg, {
    gateway: "local fixture",
    cached: false,
    canonicalAddress:
      "bafkreigwjw73wtfalktkjnowg6ntczxbp2xx6aacvlfw2wsaacbr7u656e",
  });

  assert.equal(directory.report.signingKeyStatus, "active");
  assert.equal(directory.report.keyDocumentVersion, "1");
  assert.deepEqual(
    directory.records.map((record) => record.name),
    [
      "St. George Orthodox Church",
      "V. Rev. Jason Vansuch",
      "St. George Orthodox Church Bookstore",
    ],
  );
  assert.match(directory.report.contentNotice, /not verified as an authorized parish publication/i);
});
