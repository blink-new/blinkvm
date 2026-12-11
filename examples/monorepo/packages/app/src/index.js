import { sum } from "@example/math";

/** Total of a shopping cart in cents. */
export function cartTotal(items) {
  return sum(items.map((i) => i.priceCents * i.quantity));
}
