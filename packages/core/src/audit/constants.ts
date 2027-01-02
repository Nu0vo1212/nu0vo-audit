/** Default glob exclusions applied when the caller does not pass `exclude`. */
export const DEFAULT_EXCLUDE = [
  'node_modules/**',
  '.git/**',
  '.nu0vo/**',
  'dist/**',
  'build/**',
  'coverage/**',
];

/** Directory names that are never walked. */
export const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  '.nu0vo',
  'dist',
  'build',
  'coverage',
  '.next',
  '.venv',
  'venv',
  '__pycache__',
]);

/** Cap on the skipped/covered lists returned with a findings page. */
export const SKIPPED_PAGE = 200;
export const COVERED_PAGE = 1000;

/** Integer knob with a floor; anything that is not a finite number falls back. */
export function intAtLeast(value: number | undefined, fallback: number, min: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) return fallback;
  return Math.max(min, Math.floor(value));
}
