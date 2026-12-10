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
}
