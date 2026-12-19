import { Component, OnInit, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { HttpClient } from '@angular/common/http';
import {
  LucideAngularModule,
  ShieldCheck,
  ShieldAlert,
  Smartphone,
  KeyRound,
  Lock,
  Download,
  CheckCircle2,
  QrCode,
} from 'lucide-angular';

/** The signed-in user's own two-step sign-in (auth-service routes/mfa.rs, specs/provigil-mfa.md). */
@Component({
  selector: 'app-two-step',
  standalone: true,
  imports: [CommonModule, FormsModule, LucideAngularModule],
  templateUrl: './two-step.html',
  styleUrl: './two-step.css',
})
export class TwoStep implements OnInit {
  private http = inject(HttpClient);

  ShieldCheckIcon = ShieldCheck;
  ShieldAlertIcon = ShieldAlert;
  SmartphoneIcon  = Smartphone;
  KeyRoundIcon    = KeyRound;
  LockIcon        = Lock;
  DownloadIcon    = Download;
  CheckIcon       = CheckCircle2;
  QrCodeIcon      = QrCode;

  status = signal<{ enabled: boolean; backup_left: number } | null>(null);
  /** the QR code step: shown until the first code is accepted */
  setup = signal<{ secret: string; qr: string } | null>(null);
  /** shown once, right after turning it on */
  backupCodes = signal<string[] | null>(null);
  error = signal('');
  busy = signal(false);
  password = '';
  code = '';

  ngOnInit() {
    this.load();
  }

  load() {
    this.call('get', 'status', null, r => this.status.set(r));
  }

  start() {
    this.call('post', 'setup', { password: this.password }, r => this.setup.set(r));
  }

  enable() {
    this.call('post', 'enable', { code: this.code }, r => {
      this.setup.set(null);
      this.backupCodes.set(r.backup_codes);
    });
  }

  disable() {
    this.call('post', 'disable', { password: this.password, code: this.code }, () => this.load());
  }

  cancel() {
    this.setup.set(null);
    this.error.set('');
    this.password = this.code = '';
  }

  codesSaved() {
    this.backupCodes.set(null);
    this.load();
  }

  download() {
    const text = `ProVigil backup codes (${location.host})\nEach code works once.\n\n${this.backupCodes()!.join('\n')}\n`;
    const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = 'provigil-backup-codes.txt';
    a.click();
    URL.revokeObjectURL(url);
  }

  private call(method: 'get' | 'post', path: string, body: unknown, done: (r: any) => void) {
    if (this.busy()) return;
    this.busy.set(true);
    this.error.set('');
    this.http.request<any>(method, `/api/auth/mfa/${path}`, { body }).subscribe({
      next: r => {
        this.busy.set(false);
        this.password = this.code = '';
        done(r);
      },
      error: e => {
        this.busy.set(false);
        this.code = '';
        // the QR code is too old: back to the password
        if (e.status === 410) this.setup.set(null);
        this.error.set(e.error?.message || 'The request failed. Try again.');
      },
    });
  }
}
