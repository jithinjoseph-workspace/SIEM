import { Component, OnInit, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { HttpClient } from '@angular/common/http';

/**
 * Intel exchange (siem-api taxii.rs): TAXII 2.1 feeds in, the watchlist shared out over TAXII,
 * and indicators imported from a report (PDF, text, HTML) or a STIX bundle.
 */
@Component({
  selector: 'app-intel-exchange',
  standalone: true,
  imports: [CommonModule, FormsModule],
  template: `
<section class="space-y-4 pt-6 border-t border-white/[0.08] text-zinc-200">
  <h2 class="text-lg font-semibold text-white">Intel exchange</h2>
  <div *ngIf="error()" class="p-3 rounded-lg bg-red-950/40 border border-red-800/50 text-red-300 text-sm" role="alert">{{ error() }}</div>

  <div class="rounded-xl bg-[#0a0a0d] border border-white/[0.08] p-4 space-y-3">
    <h3 class="font-semibold text-white">Import from a report or STIX bundle</h3>
    <label class="text-xs text-zinc-400 block">PDF, text, HTML or STIX JSON
      <input type="file" accept=".pdf,.txt,.html,.htm,.json,.csv" (change)="preview($event)" class="block text-xs mt-1 text-zinc-300" /></label>
    <div *ngIf="found().length" class="space-y-2">
      <div class="text-xs text-zinc-400">{{ found().length }} indicators found{{ foundTotal() > found().length ? ' (first ' + found().length + ' of ' + foundTotal() + ')' : '' }}. Untick any that are not indicators.</div>
      <div class="max-h-64 overflow-auto flex flex-wrap gap-1">
        <label *ngFor="let v of found()" class="px-1.5 rounded bg-[#111116] border border-white/[0.08] font-mono text-xs flex items-center gap-1">
          <input type="checkbox" [checked]="picked.has(v)" (change)="toggle(v)" /> {{ v }}</label>
      </div>
      <div class="flex gap-2 items-end">
        <label class="text-xs text-zinc-400">Group
          <input [(ngModel)]="group" placeholder="report name or actor" class="block bg-[#111116] border border-white/[0.1] rounded px-2 py-1 text-zinc-200" /></label>
        <button (click)="importPicked()" [disabled]="!picked.size" class="px-3 py-1.5 rounded-lg text-xs font-semibold bg-[#a931ff] hover:bg-[#931cf0] disabled:opacity-50 border border-[#a931ff]/40 text-white">Add {{ picked.size }} to the watchlist</button>
      </div>
    </div>
    <div class="text-xs text-emerald-400" role="status">{{ importMsg() }}</div>
  </div>

  <div *ngIf="s" class="rounded-xl bg-[#0a0a0d] border border-white/[0.08] p-4 space-y-3">
    <h3 class="font-semibold text-white">TAXII 2.1 feeds</h3>
    <p class="text-xs text-zinc-400">Read every hour; new indicators join the watchlist under the feed's name.</p>
    <div *ngFor="let f of s.feeds; let i = index" class="grid md:grid-cols-6 gap-2 items-end border-t border-white/[0.08] pt-2">
      <label class="text-xs text-zinc-400">Name<input [(ngModel)]="f.name" class="block w-full bg-[#111116] border border-white/[0.1] rounded px-2 py-1 text-zinc-200" /></label>
      <label class="text-xs text-zinc-400 md:col-span-2">Collection address<input [(ngModel)]="f.url" placeholder="https://host/api-root/collections/id/" class="block w-full bg-[#111116] border border-white/[0.1] rounded px-2 py-1 text-zinc-200" /></label>
      <label class="text-xs text-zinc-400">User<input [(ngModel)]="f.username" class="block w-full bg-[#111116] border border-white/[0.1] rounded px-2 py-1 text-zinc-200" /></label>
      <label class="text-xs text-zinc-400">Password or API key {{ f.password_set || f.api_key_set ? '(stored)' : '' }}
        <input type="password" [(ngModel)]="f.password" autocomplete="new-password" class="block w-full bg-[#111116] border border-white/[0.1] rounded px-2 py-1 text-zinc-200" /></label>
      <div class="flex gap-2 items-center text-xs">
        <label class="flex items-center gap-1"><input type="checkbox" [(ngModel)]="f.enabled" /> On</label>
        <button (click)="s.feeds.splice(i, 1)" class="text-red-300 hover:underline">Remove</button>
      </div>
      <div class="md:col-span-6 text-[11px] text-zinc-500">Last read {{ when(f.last_poll) }}<span *ngIf="f.last_poll"> · {{ f.last_added }} new</span><span *ngIf="f.last_error" class="text-red-400"> · {{ f.last_error }}</span></div>
    </div>
    <div class="flex gap-2 items-center">
      <button (click)="s.feeds.push({ name: '', url: '', enabled: true })" class="px-3 py-1.5 rounded-lg text-xs border border-slate-600">Add feed</button>
      <button (click)="save()" class="px-3 py-1.5 rounded-lg text-xs font-semibold bg-[#a931ff] hover:bg-[#931cf0] border border-[#a931ff]/40 text-white">Save</button>
      <button (click)="poll()" class="px-3 py-1.5 rounded-lg text-xs border border-slate-600">Read now</button>
      <span class="text-xs text-emerald-400" role="status">{{ msg() }}</span>
    </div>

    <h3 class="font-semibold pt-3 text-white">Share our watchlist (TAXII 2.1 server)</h3>
    <label class="flex items-center gap-2 text-sm"><input type="checkbox" [(ngModel)]="s.share" (change)="save()" /> Partners may read our watchlist</label>
    <div class="text-xs text-zinc-400 space-y-1">
      <div>Address: <span class="font-mono">{{ origin }}/api/taxii2/</span> · collection <span class="font-mono">{{ s.collection_id }}</span></div>
      <div>Sign-in: user <span class="font-mono">{{ username() || 'your client id' }}</span>, password = the share token{{ s.share_token_set ? ' (set, starts ' + s.share_hint + '…)' : '' }}</div>
      <button (click)="newToken()" class="px-3 py-1.5 rounded-lg text-xs border border-slate-600">{{ s.share_token_set ? 'Replace share token' : 'Make share token' }}</button>
      <div *ngIf="token()" class="p-2 rounded bg-amber-950/40 border border-amber-800/50 text-amber-200">Copy it now, it is not shown again: <span class="font-mono select-all">{{ token() }}</span></div>
    </div>
  </div>
</section>`,
})
export class IntelExchange implements OnInit {
  private http = inject(HttpClient);
  s: any = null;
  error = signal('');
  msg = signal('');
  token = signal('');
  username = signal('');
  found = signal<string[]>([]);
  foundTotal = signal(0);
  importMsg = signal('');
  picked = new Set<string>();
  group = '';
  readonly origin = window.location.origin;

  private fail = (e: any) => this.error.set(e?.error?.message || 'Request failed');

  ngOnInit() {
    this.http.get<any>('/api/v1/siem/intel/taxii').subscribe({ next: r => this.s = r.settings, error: this.fail });
  }

  save() {
    this.msg.set('');
    this.http.put<any>('/api/v1/siem/intel/taxii', { feeds: this.s.feeds, share: this.s.share }).subscribe({
      next: r => { this.s = r.settings; this.msg.set('Saved'); this.error.set(''); }, error: this.fail,
    });
  }

  poll() {
    this.msg.set('Reading…');
    this.http.post<any>('/api/v1/siem/intel/taxii/poll', {}).subscribe({
      next: r => { this.s = r.settings; this.msg.set(`${r.added} new indicators`); }, error: e => { this.msg.set(''); this.fail(e); },
    });
  }

  newToken() {
    this.http.post<any>('/api/v1/siem/intel/taxii/share-token', {}).subscribe({
      next: r => { this.token.set(r.token); this.username.set(r.username); this.ngOnInit(); }, error: this.fail,
    });
  }

  preview(ev: Event) {
    const input = ev.target as HTMLInputElement;
    const file = input.files?.[0];
    if (!file) return;
    this.importMsg.set('Reading…');
    if (!this.group) this.group = file.name.replace(/\.[^.]+$/, '');
    const reader = new FileReader();
    reader.onload = () => {
      const b64 = String(reader.result).split(',')[1] || '';
      this.http.post<any>('/api/v1/siem/intel/import/preview', { filename: file.name, content_base64: b64 }).subscribe({
        next: r => { this.found.set(r.values || []); this.foundTotal.set(r.total || 0); this.picked = new Set(r.values || []); this.importMsg.set(r.values?.length ? '' : 'No indicators found'); },
        error: e => { this.importMsg.set(''); this.fail(e); },
      });
    };
    reader.readAsDataURL(file);
    input.value = '';
  }

  toggle(v: string) { this.picked.has(v) ? this.picked.delete(v) : this.picked.add(v); }

  importPicked() {
    this.http.post<any>('/api/v1/siem/intel/import', { values: [...this.picked], group: this.group }).subscribe({
      next: r => { this.importMsg.set(`Added ${r.added} to the watchlist`); this.found.set([]); this.picked.clear(); }, error: this.fail,
    });
  }

  when(ts: number): string { return ts ? new Date(ts * 1000).toLocaleString() : 'never'; }
}
