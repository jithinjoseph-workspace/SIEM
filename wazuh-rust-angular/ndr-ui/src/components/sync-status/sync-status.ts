import { Component, Input } from '@angular/core';
import { CommonModule } from '@angular/common';

/** When an outside source (SigmaHQ, a threat feed) was last fetched; times in unix seconds, 0 = never. */
export interface Sync {
  source: string;
  last_try: number;
  last_ok: number;
  every: number;
  items: number;
  added: number;
  updated: number;
  error: string;
  needs_key: boolean;
}

/** One line: up to date, late, failed (and why), or switched off for want of an API key. */
@Component({
  selector: 'app-sync-status',
  standalone: true,
  imports: [CommonModule],
  template: `<span class="text-xs" [ngClass]="cls()">{{ text() }}</span>`,
})
export class SyncStatus {
  @Input() sync: Sync | null | undefined;
  @Input() now = Date.now() / 1000;

  private state(): 'none' | 'off' | 'failed' | 'late' | 'ok' {
    const s = this.sync;
    if (!s || !s.last_try) return 'none';
    if (s.needs_key) return 'off';
    if (s.error) return 'failed';
    // two missed rounds: the server was stopped, or the job hangs
    return this.now - s.last_ok > 2 * s.every + 3600 ? 'late' : 'ok';
  }

  text(): string {
    const s = this.sync;
    const at = (t: number) => (t ? new Date(t * 1000).toLocaleString() : 'never');
    switch (this.state()) {
      case 'none': return 'Not updated yet';
      case 'off': return `Off: ${s!.error}`;
      case 'failed': return `Failed ${at(s!.last_try)}: ${s!.error}. Last good update: ${at(s!.last_ok)}`;
      case 'late': return `Late: last updated ${at(s!.last_ok)}`;
      case 'ok': return `Updated ${at(s!.last_ok)} · ${s!.added.toLocaleString()} new${s!.updated ? ` · ${s!.updated.toLocaleString()} changed` : ''}`;
    }
  }

  cls(): string {
    return { none: 'text-slate-500', off: 'text-slate-500', failed: 'text-rose-300', late: 'text-amber-300', ok: 'text-emerald-300' }[this.state()];
  }
}
