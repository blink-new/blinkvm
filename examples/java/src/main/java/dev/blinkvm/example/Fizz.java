package dev.blinkvm.example;

/** FizzBuzz, the classic. */
public final class Fizz {
  private Fizz() {}

  public static String of(int n) {
    if (n % 15 == 0) return "FizzBuzz";
    if (n % 3 == 0) return "Fizz";
    if (n % 5 == 0) return "Buzz";
    return Integer.toString(n);
  }
}
