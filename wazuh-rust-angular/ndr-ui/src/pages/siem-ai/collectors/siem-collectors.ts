import { Component, OnInit, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { RouterLink } from '@angular/router';
import { HttpClient } from '@angular/common/http';

/**
 * Collectors: the client's Windows collectors and Linux collector appliances, and the computers
 * and devices whose logs reach ProVigil through each (siem-api collectors.rs: GET /api/v1/siem/collectors).
 */
@Component({
  selector: 'app-siem-collectors',
  standalone: true,
  imports: [CommonModule, RouterLink],
  templateUrl: './siem-collectors.html',
})
export class SiemCollectors implements OnInit {
  private http = inject(HttpClient);

  collectors = signal<any[]>([]);
  silentHours = signal(24);
  caSha256 = signal('');
  open = signal('');
  error = signal('');
  busy = signal(false);

  ngOnInit() { this.load(); }

  load() {
    this.busy.set(true);
    this.http.get<any>('/api/v1/siem/collectors').subscribe({
      next: r => { this.busy.set(false); this.collectors.set(r.collectors || []); this.silentHours.set(r.silent_after_hours || 24); this.caSha256.set(r.ca_sha256 || ''); },
      error: e => { this.busy.set(false); this.error.set(e?.error?.message || 'Request failed'); },
    });
  }

  toggle(id: string) { this.open.set(this.open() === id ? '' : id); }

  /** A computer's Windows Event Forwarding state, as the collector last read it (wecutil gr). */
  forwardingText(f: any): string {
    if (!f) return '';
    const code = Number(f.last_error) || 0;
    if (!code) return f.state === 'Active' ? 'Forwarding' : (f.state || '');
    if (code === 5) return 'Access denied: certificate or subscription permissions';
    if (code === 12002) return 'Timed out reaching the collector';
    return `${f.state || 'Error'} (error ${code})`;
  }

  /** The error text without its XML, for a tooltip. */
  plain(m: string): string { return (m || '').replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim(); }
}
