import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    // A real DOM, because what is under test is DOM interception: capture-phase
    // listeners, event cancellation, and putting text back into a composer.
    // Unit-testing those against a mock would only assert that the mock does
    // what the test told it to.
    environment: "happy-dom",
    setupFiles: ["./test/setup.js"],
    include: ["test/**/*.test.js"],
  },
});
