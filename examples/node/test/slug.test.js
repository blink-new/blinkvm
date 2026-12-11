import assert from "node:assert/strict";
import { test } from "node:test";
import { slugify } from "../src/slug.js";

test("slugify lowercases and joins words", () => {
  assert.equal(slugify("Hello, World!"), "hello-world");
});

test("slugify strips accents and edge dashes", () => {
  assert.equal(slugify("  Crème brûlée  "), "creme-brulee");
});
