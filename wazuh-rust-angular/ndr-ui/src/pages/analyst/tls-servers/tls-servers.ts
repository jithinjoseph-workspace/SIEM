import { ChangeDetectorRef, Component, OnInit, inject } from '@angular/core';
import { CommonModule } from '@angular/common';
import { LucideAngularModule, RefreshCw, ScanSearch } from 'lucide-angular';
import { Api } from '../../../services/api/api';
import { AuthService } from '../../../services/auth/auth';

interface TlsServer {
  server_ip: string;
  server_port: number;
  /** '' when the server never answered */
  fingerprint: string;
  match: string | null;
  /** ordinary servers have this fingerprint too */
  shared: boolean;
  first_seen: number;
  last_checked: number;
}

/** Outside TLS servers with their JARM fingerprint (specs/ndr-jarm.md). */
@Component({
  selector: 'app-tls-servers',
  standalone: true,
  imports: [CommonModule, LucideAngularModule],
  templateUrl: './tls-servers.html',
  styleUrl: '../honeypots/honeypots.scss',
})
export class TlsServers implements OnInit {
  private api = inject(Api);
  private auth = inject(AuthService);
  private cdr = inject(ChangeDetectorRef);

  ScanIcon = ScanSearch;
  RefreshIcon = RefreshCw;

  servers: TlsServer[] = [];
  enabled = false;
  loaded = false;
  loading = false;
  error = '';
  canSwitch = this.auth.isAdmin() || this.auth.isTenantAdmin();

  ngOnInit() { this.load(); }

  load() {
    this.run(this.api.getTlsServers(), r => {
      this.servers = r.servers;
      this.enabled = r.enabled;
      this.loaded = true;
    });
  }

  toggle() {
    const on = !this.enabled;
    if (on && !confirm('ProVigil will connect to the outside TLS servers your computers use. Their owners can see these connections. Switch it on?')) return;
    this.run(this.api.setTlsServers(on), r => this.enabled = r.enabled);
  }

  private run(call: ReturnType<Api['getTlsServers']>, done: (r: any) => void) {
    this.loading = true;
    this.error = '';
    call.subscribe({
      next: r => { done(r); this.loading = false; this.cdr.markForCheck(); },
      error: e => { this.error = e?.error?.message ?? 'The request failed'; this.loading = false; this.cdr.markForCheck(); },
    });
  }
}
