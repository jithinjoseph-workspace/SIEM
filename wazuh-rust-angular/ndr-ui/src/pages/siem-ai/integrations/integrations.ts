import { Component, OnInit, computed, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { HttpClient } from '@angular/common/http';
import { RouterLink } from '@angular/router';
import { AuthService } from '../../../services/auth/auth';

/**
 * Integrations catalogue: every connector ProVigil ships, where it is set up, and the plugin kit
 * for customer-built connectors (siem-api connectors.rs: GET|PUT /api/siem/connectors/custom,
 * POST /api/siem/connectors/custom/test, POST /api/siem/connectors/custom/:id/run).
 */
interface Item { name: string; what: string; category: string; link: string; query?: Record<string, string>;
  /** The module it belongs to; "ndr|siem" = one of them. None: every client. */
  needs?: string }

const SOAR = '/analyst/soar', INT = { tab: 'integrations' };
const SOURCES = '/tenant-admin/siem-sources';
/** The permission each analyst setup page's route asks for (app.routes.ts). */
const PAGE_PERMISSION: Record<string, string> = {
  '/analyst/agents': 'siem-agents', '/analyst/setup': 'setup', '/analyst/siem-identity': 'ueba',
  '/analyst/siem-coverage': 'siem-agents', '/analyst/siem-threat-intel': 'siem-alerts|intel', [SOAR]: 'soar',
};
const CATALOGUE: Item[] = [
  // data in
  { category: 'Data sources', name: 'ProVigil agent (Windows, Linux, macOS)', what: 'Endpoint events, inventory, FIM, EDR, configuration checks', link: '/analyst/agents', needs: 'edr' },
  { category: 'Data sources', name: 'Network sensor (Zeek, Suricata)', what: 'Every connection and 40+ protocol logs, including OT', link: '/analyst/setup', needs: 'ndr' },
  { category: 'Data sources', name: 'Syslog devices', what: 'Firewalls, switches, appliances (syslog, CEF, LEEF)', link: '/tenant-admin/syslog-devices', needs: 'siem|ueba' },
  { category: 'Data sources', name: 'Beats, Windows Event Collector, REST', what: 'Winlogbeat / Filebeat, WEC, NXLog, any HTTP sender with an ingest key', link: SOURCES, needs: 'siem|ueba' },
  { category: 'Data sources', name: 'Microsoft 365, Entra ID, Defender', what: 'Sign-ins, audit logs, Exchange / SharePoint activity, Defender alerts', link: SOURCES, needs: 'siem|ueba' },
  { category: 'Data sources', name: 'Azure network flow logs', what: 'NSG / VNet flow logs from Azure storage', link: '/tenant-admin/azure-flows', needs: 'ndr' },
  { category: 'Data sources', name: 'Splunk, Elastic, QRadar history', what: 'One-off import of past Windows events', link: SOURCES, needs: 'siem|ueba' },
  { category: 'Data sources', name: 'Active Directory', what: 'Users, groups, privileged accounts, weak points', link: '/analyst/siem-identity', needs: 'ueba' },
  { category: 'Data sources', name: 'Asset inventory and users (CSV)', what: 'Your own device and user lists', link: '/analyst/siem-coverage', needs: 'edr' },
  { category: 'Data sources', name: 'Vulnerability scanners', what: 'Nessus, Qualys, OpenVAS, Rapid7 exports', link: '/analyst/siem-coverage', needs: 'edr' },
  // threat intel
  { category: 'Threat intelligence', name: 'TAXII 2.1 feeds (in and out)', what: 'Read partner collections; share your indicators', link: '/analyst/siem-threat-intel', needs: 'threat_intel' },
  { category: 'Threat intelligence', name: 'Report import (PDF, STIX, text)', what: 'Indicators from advisories and reports', link: '/analyst/siem-threat-intel', needs: 'threat_intel' },
  { category: 'Threat intelligence', name: 'VirusTotal, Maltiverse', what: 'Look-ups during playbooks', link: SOAR, query: INT, needs: 'threat_intel' },
  // response
  { category: 'Response', name: 'EDR: Defender for Endpoint, CrowdStrike, SentinelOne', what: 'Isolate hosts, run scans', link: SOAR, query: INT, needs: 'edr' },
  { category: 'Response', name: 'NAC: Cisco ISE, Aruba ClearPass', what: 'Quarantine a device on the network', link: SOAR, query: INT, needs: 'ndr' },
  { category: 'Response', name: 'Firewalls: FortiGate, PAN-OS, pfSense, OPNsense, REST', what: 'Block addresses', link: SOAR, query: INT, needs: 'ndr|siem|edr' },
  { category: 'Response', name: 'Switches: Cisco, Aruba CX, UniFi, SNMP', what: 'Shut a switch port', link: SOAR, query: INT, needs: 'ndr' },
  { category: 'Response', name: 'Cloud: AWS security groups, Azure NSG, GCP VPC', what: 'Block addresses in the cloud', link: SOAR, query: INT, needs: 'ndr|siem|edr' },
  // collaboration
  { category: 'Tickets & notifications', name: 'Jira, ServiceNow', what: 'Tickets from cases, status synced back', link: SOAR, query: INT },
  { category: 'Tickets & notifications', name: 'Slack, Teams, Discord, Telegram, PagerDuty, e-mail', what: 'Alerts and case updates', link: SOAR, query: INT },
  { category: 'Tickets & notifications', name: 'Webhook, Shuffle, syslog forward', what: 'Send alerts to any other tool', link: SOAR, query: INT },
];

@Component({
  selector: 'app-integrations',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterLink],
  templateUrl: './integrations.html',
  styleUrls: ['./integrations.css'],
})
export class Integrations implements OnInit {
  private http = inject(HttpClient);
  private auth = inject(AuthService);

  readonly admin = this.auth.isAdmin() || this.auth.isTenantAdmin();
  /** Log sources and connectors come with SIEM or UEBA (siem-api tenancy.rs LOG_MODULES). */
  readonly takesLogs = this.auth.hasFeature('siem') || this.auth.hasFeature('ueba');
  q = signal('');
  readonly categories = [...new Set(CATALOGUE.map(i => i.category))];
  shown = computed(() => {
    const q = this.q().toLowerCase();
    return CATALOGUE.filter(i => this.licensed(i) && (!q || (i.name + ' ' + i.what).toLowerCase().includes(q)));
  });
  /** The response tools are part of SOAR, and each also needs its own module (provigil-common soar/needs.rs). */
  private licensed(i: Item): boolean {
    return (i.link !== SOAR || this.auth.hasFeature('soar')) && (!i.needs || i.needs.split('|').some(m => this.auth.hasFeature(m)));
  }
  inCategory(c: string) { return this.shown().filter(i => i.category === c); }

  /** Why this user cannot open the item's setup page (the route guards would silently send them
   *  to their home page instead), or '' when they can. */
  blocked(i: Item): string {
    if (i.link.startsWith('/tenant-admin')) {
      return this.auth.isAdmin() || this.auth.isTenantAdmin() ? '' : 'Set up by your tenant admin (Admin console)';
    }
    // the SOAR route is analyst-only (role: 'analyst'), and tenant admins are kept in /tenant-admin
    if (this.auth.isTenantAdmin() || (i.link === SOAR && this.auth.isAdmin())) return 'Set up from an analyst account';
    const perm = PAGE_PERMISSION[i.link];
    if (perm && !this.auth.hasPermission(perm)) return `Needs the '${perm.split('|').join("' or '")}' permission`;
    return i.link === SOAR && !this.auth.hasPermission('soar', 'full') ? "Needs the 'soar' permission at level full" : '';
  }

  // custom connectors
  connectors = signal<any[]>([]);
  editing = signal<any | null>(null);
  error = signal('');
  msg = signal('');
  testResult = signal<any>(null);

  ngOnInit() { if (this.takesLogs) this.load(); }

  load() {
    this.http.get<any>('/api/siem/connectors/custom').subscribe({
      next: r => this.connectors.set(r.connectors || []),
      error: () => this.connectors.set([]),
    });
  }

  add() {
    this.testResult.set(null);
    this.editing.set({ name: '', enabled: true, url: 'https://', method: 'GET', body: '', headers: [{ name: 'Authorization', value: '', secret: true }],
      records_path: '', cursor_field: '', cursor_start: '', next_page_path: '', every_minutes: 5 });
  }
  edit(c: any) { this.testResult.set(null); this.editing.set(structuredClone(c)); }

  private saveAll(list: any[]) {
    this.error.set(''); this.msg.set('');
    this.http.put<any>('/api/siem/connectors/custom', { connectors: list }).subscribe({
      next: r => { this.connectors.set(r.connectors || []); this.editing.set(null); this.msg.set('Saved'); },
      error: e => this.error.set(e?.error?.message || 'Could not save'),
    });
  }

  save() {
    const c = this.editing();
    const list = this.connectors().filter(x => x.id !== c.id);
    this.saveAll([...list, c]);
  }

  remove(c: any) {
    if (confirm(`Delete the connector "${c.name}"?`)) this.saveAll(this.connectors().filter(x => x.id !== c.id));
  }

  test() {
    this.error.set(''); this.testResult.set(null);
    this.http.post<any>('/api/siem/connectors/custom/test', this.editing()).subscribe({
      next: r => this.testResult.set(r),
      error: e => this.error.set(e?.error?.message || 'The test failed'),
    });
  }

  run(c: any) {
    this.msg.set(''); this.error.set('');
    this.http.post<any>(`/api/siem/connectors/custom/${encodeURIComponent(c.id)}/run`, {}).subscribe({
      next: r => { this.msg.set(r.connector.last_error ? `${c.name}: ${r.connector.last_error}` : `${c.name}: ${r.connector.last_count} records read`); this.load(); },
      error: e => this.error.set(e?.error?.message || 'Could not run'),
    });
  }

  when(ts: number) { return ts ? new Date(ts * 1000).toLocaleString() : 'never'; }
  json(v: any) { return JSON.stringify(v, null, 2); }
}
