/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: { ink: "#07111f", panel: "#0d1b2a", line: "#20344a", cyan: "#38d9e8" },
      boxShadow: { glow: "0 0 28px rgba(56, 217, 232, .12)" },
    },
  },
  plugins: [],
};
