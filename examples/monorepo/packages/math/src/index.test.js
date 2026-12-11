import assert from "node:assert/strict";
import { test } from "node:test";
import { sum } from "./index.js";

test("sum adds numbers", () => {
  assert.equal(sum([1, 2, 3]), 6);
  assert.equal(sum([]), 0);
});
