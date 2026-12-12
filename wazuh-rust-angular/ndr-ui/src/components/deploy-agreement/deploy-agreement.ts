import { Component, EventEmitter, OnInit, Output, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { SiemService } from '../../services/siem/siem.service';
import { downloadText } from '../../services/siem/agent-deploy';

/**
 * The monitoring and licence agreement (siem-api agreement.rs): the client's administrator reads
 * and accepts it before the first agent or collector. `covered` tells the page whether new
 * computers may be added; the server refuses them anyway until then.
 */
@Component({
  selector: 'app-deploy-agreement',
  standalone: true,
  imports: [FormsModule],
  templateUrl: './deploy-agreement.html',
})
export class DeployAgreement implements OnInit {
  private siem = inject(SiemService);

  @Output() covered = new EventEmitter<boolean>();

  data = signal<any | null>(null);
  error = signal<string | null>(null);
  busy = signal(false);
  form = { name: '', title: '', authorised: false, users_informed: false };

  ngOnInit() {
    this.load();
  }

  load() {
    this.error.set(null);
    this.siem.agreement().subscribe({
      next: r => { this.data.set(r); this.covered.emit(!!r?.ok); },
      error: e => {
        // a server from before the agreement has no such address, and asks for nothing
        if (e?.status === 404) { this.covered.emit(true); return; }
        this.error.set(e?.error?.message || 'The agreement could not be loaded.');
      },
    });
  }

  ready(): boolean {
    return this.form.name.trim().length > 2 && this.form.title.trim().length > 1 && this.form.authorised && this.form.users_informed;
  }

  accept() {
    if (!this.ready() || this.busy()) return;
    this.busy.set(true);
    this.error.set(null);
    this.siem.acceptAgreement({ ...this.form, sha256: this.data()?.sha256 }).subscribe({
      next: () => { this.busy.set(false); this.load(); },
      error: e => { this.busy.set(false); this.error.set(e?.error?.message || 'The acceptance was not stored.'); },
    });
  }

  /** The accepted text with who accepted it, else the text as offered. */
  download() {
    const d = this.data();
    downloadText(`ProVigil-agreement-${d?.ok ? d.accepted?.version : d?.version}.txt`, (d?.ok && d.accepted?.text) || d?.text || '', 'text/plain');
  }

  date(secs: number) {
    return new Date(secs * 1000).toLocaleString();
  }
}
