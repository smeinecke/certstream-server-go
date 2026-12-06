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
  presets: [
    presetWind3({ dark: 'class' }),
  ],
  shortcuts: {
    'ui-card': 'rounded-3xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900 dark:shadow-black/20',
    'ui-btn': 'inline-flex items-center justify-center gap-2 rounded-full border-none bg-white/85 px-4 py-2 text-sm font-semibold text-slate-700 no-underline shadow-sm ring-1 ring-slate-950/5 transition hover:bg-blue-50/80 hover:text-blue-700 hover:ring-blue-600/15 focus:outline-none focus:ring-4 focus:ring-blue-500/15 dark:bg-slate-800/75 dark:text-slate-200 dark:shadow-black/20 dark:ring-white/10 dark:hover:bg-slate-700/80 dark:hover:text-blue-200 dark:hover:ring-blue-400/25 dark:focus:ring-blue-400/20',
    'ui-btn-primary': 'inline-flex items-center justify-center gap-2 rounded-full border-none bg-gradient-to-r from-blue-600 to-blue-500 px-5 py-2.5 text-sm font-bold text-white no-underline shadow-sm shadow-blue-600/20 transition hover:from-blue-500 hover:to-cyan-500 hover:shadow-md hover:shadow-blue-500/20 focus:outline-none focus:ring-4 focus:ring-blue-500/20 dark:shadow-blue-950/40 dark:focus:ring-blue-400/25',
    'ui-input': 'box-border h-12 w-full rounded-2xl border border-slate-200/80 bg-white px-4 font-mono text-base text-slate-950 shadow-none outline-none transition placeholder:text-slate-400 focus:border-blue-400/70 focus:ring-2 focus:ring-blue-500/15 dark:border-slate-700/70 dark:bg-slate-950 dark:text-slate-100 dark:focus:border-blue-400/70 dark:focus:ring-blue-400/20',
    'ui-chip': 'flex cursor-pointer items-center gap-2 rounded-full border border-slate-200 bg-slate-50 px-3 py-2 text-sm font-semibold text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200',
    'ui-table': 'w-full border-separate border-spacing-0 text-sm',
    'ui-th': 'border-b border-slate-200 px-3 py-3 text-left font-bold text-slate-500 dark:border-slate-800 dark:text-slate-400',
    'ui-td': 'border-b border-slate-100 px-3 py-3 align-top dark:border-slate-800',
    'ui-row': 'hover:bg-blue-50/60 dark:hover:bg-blue-950/30',
    'ui-link': 'font-semibold text-blue-700 no-underline hover:underline dark:text-blue-300',
    'ui-muted': 'text-slate-500 dark:text-slate-400',
    'ui-hint': 'text-sm text-slate-500 dark:text-slate-400',
    'ui-track': 'h-2.5 rounded-full bg-slate-100 dark:bg-slate-800',
    'tw': 'overflow-x-auto',
    'hint': 'text-slate-500 dark:text-slate-400',
    'err': 'font-semibold text-red-700 dark:text-red-300',
    'idx': 'whitespace-nowrap',
    'opcell': 'whitespace-nowrap font-black',
    'spin': 'mr-2 inline-block h-3 w-3 animate-spin rounded-full border-2 border-slate-400 border-t-blue-600 align-[-2px] dark:border-slate-600 dark:border-t-blue-400',
    'wcnote': 'bg-amber-50/80 dark:bg-amber-950/20',
  },
}
