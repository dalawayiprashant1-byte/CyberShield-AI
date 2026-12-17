/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        navy: {
          950: '#050810',
          900: '#070B14',
          850: '#0B1221',
          800: '#0F172A',
          700: '#162036',
        },
        cyber: {
          blue: '#3B82F6',
          cyan: '#06B6D4',
          glow: '#22D3EE',
        },
      },
      fontFamily: {
        sans: [
          'Inter',
          'Noto Sans Kannada',
          'Noto Sans Devanagari',
          'Tunga',
          'Nirmala UI',
          'system-ui',
          'sans-serif',
        ],
        mono: ['JetBrains Mono', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
    },
  },
  plugins: [],
};
