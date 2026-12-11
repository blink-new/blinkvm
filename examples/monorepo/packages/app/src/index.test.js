import assert from "node:assert/strict";
import { test } from "node:test";
import { cartTotal } from "./index.js";

test("cartTotal multiplies price by quantity", () => {
  assert.equal(cartTotal([{ priceCents: 250, quantity: 2 }, { priceCents: 100, quantity: 1 }]), 600);
});
