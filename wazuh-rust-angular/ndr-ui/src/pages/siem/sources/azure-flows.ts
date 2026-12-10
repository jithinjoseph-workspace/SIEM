import { Component, OnInit, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { HttpClient } from '@angular/common/http';

/** Azure NSG / VNet flow-log containers (siem-api ms_activity.rs, /api/siem/connectors/azure-flows). */
@Component({
  selector: 'app-azure-flows',
  standalone: true,
  imports: [CommonModule, FormsModule],
  template: `
<div class="ingest-card" *ngIf="loaded()">
  <h3>Azure network flow logs</h3>
  <p class="hint">NSG or VNet flow logs in a storage account. Give each container a read and list SAS address
    (container <code>insights-logs-networksecuritygroupflowevent</code> or <code>insights-logs-flowlogflowevent</code>).
    Finished and denied flows are read every 10 minutes and checked by the network detections.</p>
  <div *ngFor="let c of containers; let i = index" class="ingest-row" style="flex-wrap: wrap; gap: 8px">
    <label>Name <input [(ngModel)]="c.name" /></label>
    <label style="flex: 1">SAS address {{ c.sas_set ? '(stored; leave empty to keep)' : '' }}
      <input type="password" [(ngModel)]="c.sas_url" autocomplete="off" style="width: 100%" /></label>
    <label><input type="checkbox" [(ngModel)]="c.enabled" /> On</label>
    <button type="button" (click)="containers.splice(i, 1)">Remove</button>
    <div class="hint" style="width: 100%">Last read {{ c.last_run ? (c.last_run * 1000 | date:'short') : 'never' }} · {{ c.flows || 0 }} flows
      <span *ngIf="c.last_error" style="color: #f87171"> · {{ c.last_error }}</span></div>
  </div>
  <div style="display: flex; gap: 8px; align-items: center">
    <button type="button" (click)="containers.push({ name: '', sas_url: '', enabled: true })">Add container</button>
    <button type="button" (click)="save()">Save</button>
    <span role="status">{{ msg() }}</span>
  </div>
</div>`,
})
export class AzureFlows implements OnInit {
  private http = inject(HttpClient);
  containers: any[] = [];
  loaded = signal(false);
  msg = signal('');

  ngOnInit() {
    // tenant admins only; others simply do not see the card
    this.http.get<any>('/api/siem/connectors/azure-flows').subscribe({ next: r => { this.containers = r.containers || []; this.loaded.set(true); }, error: () => {} });
  }

  save() {
    this.http.put<any>('/api/siem/connectors/azure-flows', { containers: this.containers }).subscribe({
      next: r => { this.containers = r.containers; this.msg.set('Saved'); },
      error: e => this.msg.set(e?.error?.message || 'Not saved'),
    });
  }
}
