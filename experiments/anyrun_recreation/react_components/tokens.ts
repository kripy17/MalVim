/**
 * Authentic ANY.RUN Design Tokens
 * Extracted from production bundles and high-resolution reference captures.
 */

export const ANYRUN_TOKENS = {
  colors: {
    bg: {
      shell: '#0A1929',        // App root background
      nav: '#081624',          // Left sidebar rail
      deck: '#0E2438',         // Cockpit decks & VM frames
      surface: '#13253B',      // Submissions feed backdrop
      card: '#162A42',         // Action cards & widgets
      row: '#182E47',          // Submissions table rows
      rowHover: '#203C5D',     // Row hover state
      inset: '#061524',        // Code & terminal containers
    },
    border: {
      subtle: 'rgba(255, 255, 255, 0.08)',
      strong: '#1C3D5D',
      cyan: '#00A2E8',
      gold: 'rgba(234, 179, 8, 0.45)',
    },
    brand: {
      cyan: '#00A2E8',
      cyanGlow: '#00B0F0',
      green: '#00D68F',        // Primary CTA (Run analysis)
      yellow: '#F1C40F',       // Beta & new badges
    },
    verdict: {
      malicious: '#E74C3C',
      suspicious: '#E67E22',
      clean: '#00B894',
    },
    text: {
      primary: '#FFFFFF',
      secondary: '#C4D7E6',
      muted: '#7193B2',
      dim: '#507191',
    },
  },
  typography: {
    fontSans: '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif',
    fontMono: '"SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace',
  },
  dimensions: {
    railExpanded: '210px',
    railCollapsed: '56px',
    rowHeight: '58px',
    cockpitSplit: '55% 45%',
  },
};
