/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        mono: ["Consolas", "Cascadia Mono", "JetBrains Mono", "monospace"],
      },
    },
  },
  plugins: [],
};
