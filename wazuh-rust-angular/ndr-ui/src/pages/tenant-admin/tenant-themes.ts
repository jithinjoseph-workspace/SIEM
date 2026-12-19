export type TenantThemeId =
  | 'obsidian-orchid'
  | 'cyber-ocean'
  | 'emerald-sentinel'
  | 'royal-indigo'
  | 'crimson-ember'
  | 'arctic-daylight';

export interface TenantThemeOption {
  id: TenantThemeId;
  name: string;
  description: string;
  mode: 'dark' | 'light';
  swatches: {
    bg: string;
    card: string;
    border: string;
    text: string;
    accent: string;
  };
}

export const DEFAULT_TENANT_THEME: TenantThemeId = 'obsidian-orchid';

export const TENANT_THEMES: TenantThemeOption[] = [
  {
    id: 'obsidian-orchid',
    name: 'Obsidian Orchid',
    description: 'Deep obsidian surfaces with luminous orchid accents.',
    mode: 'dark',
    swatches: {
      bg: '#000000',
      card: '#0a0a0f',
      border: '#980abb',
      text: '#ffffff',
      accent: '#e879f9',
    },
  },
  {
    id: 'cyber-ocean',
    name: 'Cyber Ocean',
    description: 'Abyssal navy panels with electric sky-cyan highlights.',
    mode: 'dark',
    swatches: {
      bg: '#040812',
      card: '#0b1220',
      border: '#0284c7',
      text: '#f0f9ff',
      accent: '#38bdf8',
    },
  },
  {
    id: 'emerald-sentinel',
    name: 'Emerald Sentinel',
    description: 'Carbon slate surfaces with crisp cyber-emerald accents.',
    mode: 'dark',
    swatches: {
      bg: '#050a08',
      card: '#0c1512',
      border: '#059669',
      text: '#ecfdf5',
      accent: '#34d399',
    },
  },
  {
    id: 'royal-indigo',
    name: 'Royal Indigo',
    description: 'Midnight slate surfaces with high-clarity indigo accents.',
    mode: 'dark',
    swatches: {
      bg: '#060714',
      card: '#0e1126',
      border: '#4f46e5',
      text: '#eef2ff',
      accent: '#818cf8',
    },
  },
  {
    id: 'crimson-ember',
    name: 'Crimson Ember',
    description: 'Warm charcoal obsidian with crimson-rose accents.',
    mode: 'dark',
    swatches: {
      bg: '#0a0607',
      card: '#140c0f',
      border: '#e11d48',
      text: '#fff1f2',
      accent: '#fb7185',
    },
  },
  {
    id: 'arctic-daylight',
    name: 'Arctic Daylight',
    description: 'Clean daylight surfaces with high-contrast ink typography.',
    mode: 'light',
    swatches: {
      bg: '#f1f5f9',
      card: '#ffffff',
      border: '#cbd5e1',
      text: '#0f172a',
      accent: '#4f46e5',
    },
  },
];

export function normalizeTenantTheme(raw: unknown): TenantThemeId {
  const s = typeof raw === 'string' ? raw.trim() : '';
  return TENANT_THEMES.some(t => t.id === s) ? (s as TenantThemeId) : DEFAULT_TENANT_THEME;
}
