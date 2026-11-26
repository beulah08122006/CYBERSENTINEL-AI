/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx,ts,tsx}'],
  theme: {
    extend: {
      colors: {
        soc: {
          canvas: '#070D18',
          rail: '#0A1220',
          panel: '#0E192B',
          elevated: '#132238',
          input: '#09111E',
          border: '#1B2D47',
          borderActive: '#2B4C78',
          cyan: '#22D3EE',
          blue: '#3B82F6',
          critical: '#EF4444',
          high: '#F97316',
          medium: '#F59E0B',
          low: '#38BDF8',
          healthy: '#10B981',
          text: '#E6EEF8',
          secondary: '#94A8C4',
          muted: '#5F7492',
        },
      },
      fontFamily: {
        sans: ['Inter', 'IBM Plex Sans', 'system-ui', 'sans-serif'],
        mono: ['IBM Plex Mono', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
    },
  },
  plugins: [],
}
