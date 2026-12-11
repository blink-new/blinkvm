package dev.blinkvm.example;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class FizzTest {
  @Test
  void multiples() {
    assertEquals("Fizz", Fizz.of(9));
    assertEquals("Buzz", Fizz.of(10));
    assertEquals("FizzBuzz", Fizz.of(30));
    assertEquals("7", Fizz.of(7));
  }
}
