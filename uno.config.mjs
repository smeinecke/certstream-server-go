import presetWind3 from '@unocss/preset-wind3'

export default {
  preflights: [
    {
      getCSS: () => `
        *, ::before, ::after {
          box-sizing: border-box;
          border-width: 0;
          border-style: solid;
          border-color: rgb(226 232 240);
        }
        body {
          margin: 0;
        }
        blockquote, dl, dd, h1, h2, h3, h4, h5, h6, hr, figure, p, pre {
          margin: 0;
        }
        button, input, optgroup, select, textarea {
          margin: 0;
          padding: 0;
          font: inherit;
          color: inherit;
        }
        button, select {
          text-transform: none;
        }
        button, [type='button'], [type='reset'], [type='submit'] {
          appearance: button;
          background-color: transparent;
          background-image: none;
        }
      `,
    },
  ],
  theme: {
    fontFamily: {
      sans: 'ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,Inter,"Noto Sans",sans-serif',
    },
  },
  presets: [
    presetWind3({ dark: 'class' }),
  ],
  shortcuts: {
    'ui-card': 'rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900',
    'ui-btn': 'inline-flex items-center justify-center gap-2 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-700 no-underline transition-colors hover:bg-slate-50 hover:text-slate-950 focus:outline-none focus:ring-2 focus:ring-blue-500/30 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800 dark:hover:text-white dark:focus:ring-blue-400/30',
    'ui-btn-primary': 'inline-flex items-center justify-center gap-2 rounded-md border border-blue-600 bg-blue-600 px-4 py-2 text-sm font-medium text-white no-underline transition-colors hover:border-blue-700 hover:bg-blue-700 focus:outline-none focus:ring-2 focus:ring-blue-500/30 dark:border-blue-500 dark:bg-blue-600 dark:hover:border-blue-500 dark:hover:bg-blue-500 dark:focus:ring-blue-400/30',
    'ui-input': 'box-border h-10 w-full rounded-md border border-slate-300 bg-white px-3 font-mono text-sm text-slate-950 shadow-none outline-none transition-colors placeholder:text-slate-400 focus:border-blue-500 focus:ring-2 focus:ring-blue-500/20 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:focus:border-blue-400 dark:focus:ring-blue-400/20',
    'ui-chip': 'flex cursor-pointer items-center gap-2 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm font-medium text-slate-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200',
    'ui-badge': 'inline-flex items-center rounded-md border border-slate-200 bg-slate-50 px-2 py-0.5 text-xs font-medium text-slate-600 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300',
    'ui-table': 'w-full border-separate border-spacing-0 text-sm',
    'ui-th': 'border-b border-slate-200 px-3 py-2.5 text-left font-semibold text-slate-500 dark:border-slate-800 dark:text-slate-400',
    'ui-td': 'border-b border-slate-100 px-3 py-2.5 align-top dark:border-slate-800',
    'ui-row': 'hover:bg-slate-50 dark:hover:bg-slate-800/50',
    'ui-link': 'font-medium text-blue-700 no-underline hover:underline dark:text-blue-300',
    'ui-muted': 'text-slate-500 dark:text-slate-400',
    'ui-hint': 'text-sm text-slate-500 dark:text-slate-400',
    'ui-track': 'h-2 rounded-sm bg-slate-100 dark:bg-slate-800',
    'tw': 'overflow-x-auto',
    'hint': 'text-slate-500 dark:text-slate-400',
    'err': 'font-semibold text-red-700 dark:text-red-300',
    'idx': 'whitespace-nowrap',
    'opcell': 'whitespace-nowrap font-semibold',
    'spin': 'mr-2 inline-block h-3 w-3 animate-spin rounded-full border-2 border-slate-400 border-t-blue-600 align-[-2px] dark:border-slate-600 dark:border-t-blue-400',
    'wcnote': 'bg-amber-50/80 dark:bg-amber-950/20',
  },
}
