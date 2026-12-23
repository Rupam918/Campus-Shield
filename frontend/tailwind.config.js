/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: { ink: "#050A14", deep: "#0A1226", cy: "#22D3EE", bl: "#3B82F6", crit: "#F43F5E", high: "#F97316", med: "#FACC15", low: "#22C55E" },
      fontFamily: { sans: ["Space Grotesk", "Inter", "system-ui", "sans-serif"], mono: ["JetBrains Mono", "ui-monospace", "monospace"] },
      keyframes: { pulseRing: { "0%": { transform: "scale(.8)", opacity: ".9" }, "100%": { transform: "scale(2.2)", opacity: "0" } },
                   scan: { "0%": { transform: "translateY(-100%)" }, "100%": { transform: "translateY(100%)" } } },
      animation: { pulseRing: "pulseRing 1.6s ease-out infinite", scan: "scan 6s linear infinite" },
    },
  },
  plugins: [],
};
