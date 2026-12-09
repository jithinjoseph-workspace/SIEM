import { Component, OnInit, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { HttpClient } from '@angular/common/http';
import { FormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';

interface Chain { name: string; tactics: string[]; window_minutes: number; enabled: boolean; }
interface EngineSettings { enabled: boolean; threshold: number; half_life_hours: number; per_rule_cap: number; response_mode: string; chains: Chain[]; }
interface RuleHealth {
  rule_key: string; rule_name: string; signals_7d: number; hosts: number; per_host_day: number; fidelity: number;
  verdicts: { true_positive: number; false_positive: number; benign: number }; incident_share: number; hidden: number; loud_and_wrong: boolean;
}
interface Exception { id: string; rule_key: string; rule_name: string; entity: string; process: string; expires: number; reason: string; by: string; }
interface Entity { entity: string; name: string; role: string; criticality: number; manual: boolean; learning: boolean; risk_24h: number; signals_24h: number; }

/** XDR correlation tuning (specs/xdr-correlation-and-noise.md A5/A6): settings, rule health, exceptions, machines. */
@Component({
  selector: 'app-xdr-tuning',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterLink],
  templateUrl: './xdr-tuning.html',
  styleUrls: ['../alerts/xdr-alerts.css', './xdr-tuning.css'],
})
export class XdrTuning implements OnInit {
  tab = signal<'settings' | 'rules' | 'exceptions' | 'machines'>('rules');
  settings = signal<EngineSettings | null>(null);
  rules = signal<RuleHealth[]>([]);
  exceptions = signal<{ exception: Exception; hits_30d: number }[]>([]);
  entities = signal<Entity[]>([]);
  msg = signal('');
  busy = signal(false);
  /** chains edited as text: tactics comma separated */
  chainText: Record<number, string> = {};
  /** the exception form, opened from a rule */
  exRule: RuleHealth | null = null;
  exEntity = '';
  exProcess = '';
  exDays = 90;
  exReason = '';

  readonly roles = ['workstation', 'server', 'domain_controller', 'critical'];

  constructor(private http: HttpClient) {}

  ngOnInit() {
    this.loadSettings();
    this.loadRules();
  }

  show(t: 'settings' | 'rules' | 'exceptions' | 'machines') {
    this.tab.set(t);
    this.msg.set('');
    if (t === 'exceptions') this.loadExceptions();
    if (t === 'machines') this.loadEntities();
    if (t === 'rules') this.loadRules();
  }

  private fail(e: any) {
    this.busy.set(false);
    this.msg.set(e?.error?.error || 'The request failed');
  }

  loadSettings() {
    this.http.get<{ settings: EngineSettings }>('/api/xdr/engine/settings').subscribe({
      next: r => {
        this.settings.set(r.settings);
        this.chainText = {};
        r.settings.chains.forEach((c, i) => (this.chainText[i] = c.tactics.join(', ')));
      },
      error: e => this.fail(e),
    });
  }

  addChain() {
    const s = this.settings();
    if (!s) return;
    s.chains.push({ name: 'New chain', tactics: [], window_minutes: 120, enabled: true });
    this.chainText[s.chains.length - 1] = '';
  }

  removeChain(i: number) {
    const s = this.settings();
    if (!s) return;
    s.chains.splice(i, 1);
    this.chainText = {};
    s.chains.forEach((c, j) => (this.chainText[j] = c.tactics.join(', ')));
  }

  saveSettings() {
    const s = this.settings();
    if (!s) return;
    s.chains.forEach((c, i) => (c.tactics = (this.chainText[i] ?? '').split(',').map(t => t.trim().toLowerCase().replace(/\s+/g, '-')).filter(t => t)));
    this.busy.set(true);
    this.http.put<{ settings: EngineSettings }>('/api/xdr/engine/settings', s).subscribe({
      next: () => { this.busy.set(false); this.msg.set('Saved. The next correlation pass (within 30 seconds) uses them.'); this.loadSettings(); },
      error: e => this.fail(e),
    });
  }

  loadRules() {
    this.http.get<{ rules: RuleHealth[] }>('/api/xdr/rule-health').subscribe({ next: r => this.rules.set(r.rules ?? []), error: e => this.fail(e) });
  }

  loadExceptions() {
    this.http.get<{ exceptions: { exception: Exception; hits_30d: number }[] }>('/api/xdr/exceptions').subscribe({ next: r => this.exceptions.set(r.exceptions ?? []), error: e => this.fail(e) });
  }

  loadEntities() {
    this.http.get<{ entities: Entity[] }>('/api/xdr/entities').subscribe({ next: r => this.entities.set(r.entities ?? []), error: e => this.fail(e) });
  }

  openException(r: RuleHealth) {
    this.exRule = r;
    this.exEntity = '';
    this.exProcess = '';
    this.exDays = 90;
    this.exReason = '';
    this.msg.set('');
  }

  addException() {
    if (!this.exRule) return;
    this.busy.set(true);
    this.http.post('/api/xdr/exceptions', { rule_key: this.exRule.rule_key, entity: this.exEntity.trim(), process: this.exProcess.trim(), days: this.exDays, reason: this.exReason }).subscribe({
      next: () => { this.busy.set(false); this.exRule = null; this.msg.set('Exception added: the rule no longer adds risk where it matches.'); this.loadRules(); },
      error: e => this.fail(e),
    });
  }

  removeException(id: string) {
    this.http.delete(`/api/xdr/exceptions/${encodeURIComponent(id)}`).subscribe({ next: () => this.loadExceptions(), error: e => this.fail(e) });
  }

  saveEntity(e: Entity, reset = false) {
    const body = reset ? { reset: true } : { role: e.role, criticality: Number(e.criticality) };
    this.http.put(`/api/xdr/entities/${encodeURIComponent(e.entity)}`, body).subscribe({
      next: () => { this.msg.set(`${e.name}: saved`); this.loadEntities(); },
      error: err => this.fail(err),
    });
  }

  pct(x: number): string {
    return `${Math.round(x * 100)}%`;
  }

  date(s: number): string {
    return new Date(s * 1000).toLocaleDateString();
  }
}
