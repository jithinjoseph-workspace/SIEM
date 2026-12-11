import { Component, computed, inject, input, output, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import {
  LucideAngularModule,
  X, LayoutTemplate, Layers, Plus, Lock, Check, Sparkles, RotateCcw, Eye, EyeOff, ArrowUp, ArrowDown, ArrowLeft, ArrowRight, SlidersHorizontal, Database
} from 'lucide-angular';
import {
  CustomQueryConfig,
  OVERVIEW_TEMPLATES,
  OVERVIEW_WIDGET_REGISTRY,
  OverviewLayoutService,
  OverviewTemplateId,
  OverviewTemplateMeta,
  OverviewWidgetKey,
} from '../../../services/overview-layout/overview-layout.service';

const QUERY_FIELDS: Record<'alerts' | 'events' | 'network', string[]> = {
  alerts: ['agent_name', 'rule_id', 'rule_level', 'rule_description', 'mitre_tactic', 'mitre_technique', 'src_ip', 'dst_ip', 'user', 'location'],
  events: ['agent_id', 'source', 'location'],
  network: ['src_ip', 'dst_ip', 'dst_port', 'event_type', 'proto', 'source', 'sensor_id'],
};

@Component({
  selector: 'app-overview-settings-modal',
  standalone: true,
  imports: [CommonModule, FormsModule, LucideAngularModule],
  template: `
    <div class="cms-backdrop" (click)="closed.emit()">
      <div class="cms-modal" (click)="$event.stopPropagation()">
        <header class="cms-modal-header">
          <div class="cms-title-wrap">
            <div class="cms-title-icon">
              <lucide-icon [name]="SlidersIcon" class="w-5 h-5"></lucide-icon>
            </div>
            <div>
              <h3>Overview CMS &amp; Layout Studio</h3>
              <p>Choose a service template, manage sections, or add built-in &amp; custom query widgets.</p>
            </div>
          </div>
          <button type="button" class="cms-close-btn" (click)="closed.emit()" aria-label="Close settings">
            <lucide-icon [name]="XIcon" class="w-5 h-5"></lucide-icon>
          </button>
        </header>

        <nav class="cms-tabs">
          <button type="button" class="cms-tab" [class.active]="activeTab() === 'templates'" (click)="activeTab.set('templates')">
            <lucide-icon [name]="TemplateIcon" class="w-4 h-4"></lucide-icon>
            Templates
          </button>
          <button type="button" class="cms-tab" [class.active]="activeTab() === 'widgets'" (click)="activeTab.set('widgets')">
            <lucide-icon [name]="LayersIcon" class="w-4 h-4"></lucide-icon>
            Sections &amp; Widgets
          </button>
          <button type="button" class="cms-tab" [class.active]="activeTab() === 'custom'" (click)="activeTab.set('custom')">
            <lucide-icon [name]="DbIcon" class="w-4 h-4"></lucide-icon>
            Custom Query Widget
          </button>
        </nav>

        <div class="cms-modal-body">
          @if (activeTab() === 'templates') {
            <div class="tpl-section">
              <div class="tpl-section-head">
                <h4>Single-Service Default Templates</h4>
                <span>Tailored for standalone NDR, SIEM, or EDR deployments</span>
              </div>
              <div class="tpl-grid">
                @for (tpl of singleTemplates; track tpl.id) {
                  <div class="tpl-card" [class.active]="activeTemplateId() === tpl.id" [class.locked]="!layoutService.isTemplateLicensed(tpl)">
                    <div class="tpl-preview">
                      @for (blk of tpl.previewBlocks; track $index) {
                        <span class="tpl-blk" [style.grid-column]="'span ' + blk" [style.border-color]="tpl.accent + '55'"></span>
                      }
                    </div>
                    <div class="tpl-meta">
                      <div class="tpl-name-row">
                        <strong>{{ tpl.name }}</strong>
                        @if (recommendedId === tpl.id) {
                          <span class="tpl-pill rec"><lucide-icon [name]="SparklesIcon" class="w-3 h-3"></lucide-icon> Match</span>
                        }
                        @if (activeTemplateId() === tpl.id) {
                          <span class="tpl-pill current"><lucide-icon [name]="CheckIcon" class="w-3 h-3"></lucide-icon> Active</span>
                        }
                        @if (!layoutService.isTemplateLicensed(tpl)) {
                          <span class="tpl-pill lock"><lucide-icon [name]="LockIcon" class="w-3 h-3"></lucide-icon> Unlicensed</span>
                        }
                      </div>
                      <p>{{ tpl.description }}</p>
                      <div class="tpl-services">
                        @for (svc of tpl.requiredServices; track svc) {
                          <span class="svc-tag">{{ svc | uppercase }}</span>
                        }
                      </div>
                    </div>
                    <div class="tpl-actions">
                      <button type="button" class="btn-ghost" [disabled]="!layoutService.isTemplateLicensed(tpl)" (click)="applyAndCustomize(tpl)">
                        Customize
                      </button>
                      <button type="button" class="btn-primary" [disabled]="!layoutService.isTemplateLicensed(tpl)" (click)="applyAndSave(tpl)">
                        Apply &amp; Save
                      </button>
                    </div>
                  </div>
                }
              </div>
            </div>

            <div class="tpl-section">
              <div class="tpl-section-head">
                <h4>Combined-Service Templates</h4>
                <span>Unified multi-service layouts for NDR, SIEM &amp; EDR combinations</span>
              </div>
              <div class="tpl-grid">
                @for (tpl of combinedTemplates; track tpl.id) {
                  <div class="tpl-card" [class.active]="activeTemplateId() === tpl.id" [class.locked]="!layoutService.isTemplateLicensed(tpl)">
                    <div class="tpl-preview">
                      @for (blk of tpl.previewBlocks; track $index) {
                        <span class="tpl-blk" [style.grid-column]="'span ' + blk" [style.border-color]="tpl.accent + '55'"></span>
                      }
                    </div>
                    <div class="tpl-meta">
                      <div class="tpl-name-row">
                        <strong>{{ tpl.name }}</strong>
                        @if (recommendedId === tpl.id) {
                          <span class="tpl-pill rec"><lucide-icon [name]="SparklesIcon" class="w-3 h-3"></lucide-icon> Match</span>
                        }
                        @if (activeTemplateId() === tpl.id) {
                          <span class="tpl-pill current"><lucide-icon [name]="CheckIcon" class="w-3 h-3"></lucide-icon> Active</span>
                        }
                        @if (!layoutService.isTemplateLicensed(tpl)) {
                          <span class="tpl-pill lock"><lucide-icon [name]="LockIcon" class="w-3 h-3"></lucide-icon> Unlicensed</span>
                        }
                      </div>
                      <p>{{ tpl.description }}</p>
                      <div class="tpl-services">
                        @for (svc of tpl.requiredServices; track svc) {
                          <span class="svc-tag">{{ svc | uppercase }}</span>
                        }
                      </div>
                    </div>
                    <div class="tpl-actions">
                      <button type="button" class="btn-ghost" [disabled]="!layoutService.isTemplateLicensed(tpl)" (click)="applyAndCustomize(tpl)">
                        Customize
                      </button>
                      <button type="button" class="btn-primary" [disabled]="!layoutService.isTemplateLicensed(tpl)" (click)="applyAndSave(tpl)">
                        Apply &amp; Save
                      </button>
                    </div>
                  </div>
                }
              </div>
            </div>
          }

          @if (activeTab() === 'widgets') {
            <div class="cms-split">
              <div class="cms-box">
                <div class="cms-box-head">
                  <h4>Overview Sections</h4>
                  <div class="add-sec-row">
                    <input type="text" [(ngModel)]="newSectionTitle" placeholder="New section name..." class="cms-input" />
                    <button type="button" class="btn-primary sm" (click)="createSection()">
                      <lucide-icon [name]="PlusIcon" class="w-3.5 h-3.5"></lucide-icon> Add
                    </button>
                  </div>
                </div>
                <div class="sec-list">
                  @for (sec of workingLayout().sections; track sec.id; let idx = $index) {
                    <div class="sec-row" [class.hidden-sec]="!sec.visible">
                      <span class="svc-tag">{{ sec.service | uppercase }}</span>
                      <input type="text" [ngModel]="sec.title" (ngModelChange)="layoutService.renameSection(sec.id, $event)" class="cms-input flex-1" />
                      <span class="sec-count">{{ sec.widgets.length }} widgets</span>
                      <button type="button" class="icon-btn" (click)="layoutService.moveSection(sec.id, -1)" [disabled]="idx === 0" title="Move Up">
                        <lucide-icon [name]="UpIcon" class="w-3.5 h-3.5"></lucide-icon>
                      </button>
                      <button type="button" class="icon-btn" (click)="layoutService.moveSection(sec.id, 1)" [disabled]="idx === workingLayout().sections.length - 1" title="Move Down">
                        <lucide-icon [name]="DownIcon" class="w-3.5 h-3.5"></lucide-icon>
                      </button>
                      <button type="button" class="icon-btn" (click)="layoutService.toggleSectionVisibility(sec.id)" [title]="sec.visible ? 'Hide section' : 'Show section'">
                        <lucide-icon [name]="sec.visible ? EyeIcon : EyeOffIcon" class="w-3.5 h-3.5"></lucide-icon>
                      </button>
                    </div>
                  }
                </div>
              </div>

              <div class="cms-box">
                <div class="cms-box-head">
                  <h4>Add Built-In Widgets</h4>
                  <div class="filter-pills">
                    <button type="button" [class.active]="widgetFilter() === 'all'" (click)="widgetFilter.set('all')">All</button>
                    <button type="button" [class.active]="widgetFilter() === 'ndr'" (click)="widgetFilter.set('ndr')">NDR</button>
                    <button type="button" [class.active]="widgetFilter() === 'siem'" (click)="widgetFilter.set('siem')">SIEM</button>
                    <button type="button" [class.active]="widgetFilter() === 'edr'" (click)="widgetFilter.set('edr')">EDR</button>
                  </div>
                </div>
                <div class="target-row">
                  <label>Target Section:</label>
                  <select [ngModel]="targetSectionId()" (ngModelChange)="targetSectionId.set($event)" class="cms-select">
                    @for (sec of workingLayout().sections; track sec.id) {
                      <option [value]="sec.id">{{ sec.title }}</option>
                    }
                  </select>
                </div>
                <div class="widget-catalog">
                  @for (w of filteredCatalog(); track w.key) {
                    <div class="cat-item">
                      <div class="cat-info">
                        <div class="cat-title-row">
                          <span class="svc-tag">{{ w.service | uppercase }}</span>
                          <strong>{{ w.title }}</strong>
                        </div>
                        <p>{{ w.description }}</p>
                      </div>
                      @if (isWidgetAdded(w.key)) {
                        <button type="button" class="btn-added sm" (click)="addBuiltInWidget(w.key)" title="Added to this section (click to add another)">
                          <lucide-icon [name]="CheckIcon" class="w-3.5 h-3.5"></lucide-icon> Added
                        </button>
                      } @else {
                        <button type="button" class="btn-primary sm" (click)="addBuiltInWidget(w.key)">
                          <lucide-icon [name]="PlusIcon" class="w-3.5 h-3.5"></lucide-icon> Add
                        </button>
                      }
                    </div>
                  }
                </div>
              </div>
            </div>

            <!-- Live Section Layout Preview -->
            @if (targetSection(); as previewSec) {
              <div class="cms-box preview-box">
                <div class="cms-box-head">
                  <div>
                    <h4>Live Section Preview — {{ previewSec.title }}</h4>
                    <span class="panel-note">Updates immediately as you add, reorder, or remove widgets (12-column grid)</span>
                  </div>
                  <span class="sec-count">{{ previewSec.widgets.length }} widgets</span>
                </div>
                <div class="live-preview-grid">
                  @for (pw of previewSec.widgets; track pw.instanceId; let pIdx = $index) {
                    <div
                      class="live-preview-item"
                      [class.just-added]="lastAddedKey() === pw.widgetKey"
                      [attr.data-svc]="getWidgetService(pw.widgetKey)"
                      [style.grid-column]="'span ' + pw.colSpan">
                      <div class="lp-top">
                        <span class="lp-title" [title]="pw.customQueryConfig?.title || getWidgetTitle(pw.widgetKey)">
                          {{ pw.customQueryConfig?.title || getWidgetTitle(pw.widgetKey) }}
                        </span>
                        <span class="lp-span">{{ pw.colSpan }}c</span>
                      </div>
                      <div class="lp-actions">
                        <button type="button" (click)="layoutService.reorderWidgets(previewSec.id, pIdx, pIdx - 1)" [disabled]="pIdx === 0" title="Move left">
                          <lucide-icon [name]="LeftIcon" class="w-3 h-3"></lucide-icon>
                        </button>
                        <button type="button" (click)="layoutService.reorderWidgets(previewSec.id, pIdx, pIdx + 1)" [disabled]="pIdx === previewSec.widgets.length - 1" title="Move right">
                          <lucide-icon [name]="RightIcon" class="w-3 h-3"></lucide-icon>
                        </button>
                        <button type="button" class="lp-remove" (click)="layoutService.removeWidget(previewSec.id, pw.instanceId)" title="Remove widget">
                          <lucide-icon [name]="XIcon" class="w-3 h-3"></lucide-icon>
                        </button>
                      </div>
                    </div>
                  } @empty {
                    <div class="lp-empty">No widgets in this section yet. Click <strong>+ Add</strong> above to preview them here.</div>
                  }
                </div>
              </div>
            }
          }

          @if (activeTab() === 'custom') {
            <div class="cms-box">
              <div class="cms-box-head">
                <h4>Build a Custom Query Widget</h4>
                <span class="panel-note">Powered by live ClickHouse query engine (Count, Top 10, Timeline)</span>
              </div>
              <div class="cq-form-grid">
                <label>
                  <span>Widget Title</span>
                  <input type="text" [(ngModel)]="customDraft.title" placeholder="e.g. Top Source IPs (24h)" class="cms-input" />
                </label>
                <label>
                  <span>Target Section</span>
                  <select [ngModel]="targetSectionId()" (ngModelChange)="targetSectionId.set($event)" class="cms-select">
                    @for (sec of workingLayout().sections; track sec.id) {
                      <option [value]="sec.id">{{ sec.title }}</option>
                    }
                  </select>
                </label>
                <label>
                  <span>Data Source</span>
                  <select [(ngModel)]="customDraft.source" (ngModelChange)="onQuerySourceChange()" class="cms-select">
                    <option value="alerts">Alerts (SIEM/EDR)</option>
                    <option value="events">Events (Raw Logs)</option>
                    <option value="network">Network Events (NDR)</option>
                  </select>
                </label>
                <label>
                  <span>Visualization</span>
                  <select [(ngModel)]="customDraft.kind" class="cms-select">
                    <option value="count">Single Metric (Count)</option>
                    <option value="top">Top 10 Breakdown</option>
                    <option value="timeline">Time-Series Timeline</option>
                  </select>
                </label>
                @if (customDraft.kind === 'top') {
                  <label>
                    <span>Group By Field</span>
                    <select [(ngModel)]="customDraft.field" class="cms-select">
                      @for (f of fieldsForSource(); track f) {
                        <option [value]="f">{{ f }}</option>
                      }
                    </select>
                  </label>
                }
                <label>
                  <span>Time Window</span>
                  <select [(ngModel)]="customDraft.hours" class="cms-select">
                    <option [ngValue]="1">Last 1 hour</option>
                    <option [ngValue]="24">Last 24 hours</option>
                    <option [ngValue]="168">Last 7 days</option>
                    <option [ngValue]="720">Last 30 days</option>
                    <option [ngValue]="2160">Last 90 days</option>
                  </select>
                </label>
                <label>
                  <span>Filter Field (Optional)</span>
                  <select [(ngModel)]="customDraft.filter_field" class="cms-select">
                    <option value="">All records</option>
                    @for (f of fieldsForSource(); track f) {
                      <option [value]="f">{{ f }}</option>
                    }
                  </select>
                </label>
                @if (customDraft.filter_field) {
                  <label>
                    <span>Filter Value</span>
                    <input type="text" [(ngModel)]="customDraft.filter_value" placeholder="Exact match..." class="cms-input" />
                  </label>
                }
                @if (customDraft.source === 'alerts') {
                  <label>
                    <span>Min Rule Level</span>
                    <input type="number" min="0" max="16" [(ngModel)]="customDraft.min_level" class="cms-input" />
                  </label>
                }
              </div>
              <div class="cq-form-footer">
                <button type="button" class="btn-primary" (click)="addCustomQueryWidget()">
                  <lucide-icon [name]="PlusIcon" class="w-4 h-4"></lucide-icon> Add Custom Widget to Overview
                </button>
              </div>
            </div>
          }
        </div>

        <footer class="cms-modal-footer">
          <button type="button" class="btn-ghost" (click)="resetDefault()">
            <lucide-icon [name]="ResetIcon" class="w-4 h-4"></lucide-icon> Reset to Recommended Default
          </button>
          <div class="footer-right">
            <button type="button" class="btn-ghost" (click)="enterVisualEditor()">
              Open Visual Drag &amp; Resize Mode
            </button>
            <button type="button" class="btn-primary" (click)="saveAndClose()">
              <lucide-icon [name]="CheckIcon" class="w-4 h-4"></lucide-icon> Save Changes
            </button>
          </div>
        </footer>
      </div>
    </div>
  `,
  styles: [`
    .cms-backdrop {
      position: fixed; inset: 0; z-index: 1000;
      background: rgba(2, 6, 23, 0.8); backdrop-filter: blur(8px);
      display: flex; align-items: center; justify-content: center; padding: 20px;
    }
    .cms-modal {
      width: min(1060px, 100%); max-height: 88vh;
      background: #060d18; border: 1px solid rgba(34, 197, 94, 0.25);
      border-radius: 16px; box-shadow: 0 24px 60px rgba(0, 0, 0, 0.75);
      display: flex; flex-direction: column; overflow: hidden; color: #e2e8f0;
    }
    .cms-modal-header {
      padding: 18px 22px; border-bottom: 1px solid rgba(148, 163, 184, 0.14);
      display: flex; align-items: center; justify-content: space-between; gap: 16px;
    }
    .cms-title-wrap { display: flex; align-items: center; gap: 12px; }
    .cms-title-icon {
      width: 40px; height: 40px; border-radius: 10px; display: grid; place-items: center;
      background: rgba(34, 197, 94, 0.14); color: #4ade80; border: 1px solid rgba(34, 197, 94, 0.3);
    }
    .cms-modal-header h3 { margin: 0; font-size: 18px; font-weight: 700; color: #ffffff; }
    .cms-modal-header p { margin: 2px 0 0; font-size: 12px; color: #7a9aaa; }
    .cms-close-btn {
      padding: 6px; border-radius: 8px; border: 1px solid rgba(148, 163, 184, 0.2);
      background: transparent; color: #94a3b8; cursor: pointer;
    }
    .cms-close-btn:hover { color: #ffffff; border-color: rgba(255, 255, 255, 0.4); }
    .cms-tabs {
      display: flex; gap: 6px; padding: 10px 22px; background: rgba(15, 23, 42, 0.6);
      border-bottom: 1px solid rgba(148, 163, 184, 0.12);
    }
    .cms-tab {
      display: inline-flex; align-items: center; gap: 7px; padding: 8px 14px; border-radius: 8px;
      font-size: 13px; font-weight: 600; color: #94a3b8; background: transparent; border: 1px solid transparent; cursor: pointer;
    }
    .cms-tab.active {
      background: rgba(34, 197, 94, 0.14); color: #4ade80; border-color: rgba(34, 197, 94, 0.3);
    }
    .cms-modal-body { padding: 20px 22px; overflow-y: auto; flex: 1; display: flex; flex-direction: column; gap: 22px; }
    .tpl-section-head { display: flex; align-items: baseline; justify-content: space-between; margin-bottom: 12px; gap: 12px; flex-wrap: wrap; }
    .tpl-section-head h4 { margin: 0; font-size: 14px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.08em; color: #f8fafc; }
    .tpl-section-head span { font-size: 12px; color: #7a9aaa; }
    .tpl-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(290px, 1fr)); gap: 14px; }
    .tpl-card {
      padding: 14px; border-radius: 12px; background: rgba(15, 23, 42, 0.72);
      border: 1px solid rgba(148, 163, 184, 0.16); display: flex; flex-direction: column; gap: 12px;
      transition: border-color 150ms ease, transform 150ms ease;
    }
    .tpl-card:hover:not(.locked) { border-color: rgba(34, 197, 94, 0.45); transform: translateY(-1px); }
    .tpl-card.active { border-color: #22c55e; box-shadow: 0 0 0 1px rgba(34, 197, 94, 0.35); }
    .tpl-card.locked { opacity: 0.55; }
    .tpl-preview {
      display: grid; grid-template-columns: repeat(12, 1fr); gap: 4px; padding: 8px;
      background: rgba(2, 6, 23, 0.7); border-radius: 8px; min-height: 44px;
    }
    .tpl-blk { height: 14px; border-radius: 3px; background: rgba(148, 163, 184, 0.14); border: 1px solid; }
    .tpl-name-row { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
    .tpl-name-row strong { font-size: 14px; color: #ffffff; margin-right: auto; }
    .tpl-meta p { margin: 6px 0 8px; font-size: 12px; color: #94a3b8; line-height: 1.45; }
    .tpl-services { display: flex; gap: 5px; flex-wrap: wrap; }
    .svc-tag {
      font-family: var(--font-mono); font-size: 10px; font-weight: 700; padding: 2px 6px; border-radius: 5px;
      background: rgba(56, 189, 248, 0.12); color: #7dd3fc; border: 1px solid rgba(56, 189, 248, 0.25);
    }
    .tpl-pill {
      display: inline-flex; align-items: center; gap: 4px; font-size: 10px; font-weight: 700;
      padding: 2px 7px; border-radius: 999px; font-family: var(--font-mono);
    }
    .tpl-pill.rec { background: rgba(34, 197, 94, 0.16); color: #4ade80; }
    .tpl-pill.current { background: rgba(6, 182, 212, 0.16); color: #22d3ee; }
    .tpl-pill.lock { background: rgba(244, 63, 94, 0.16); color: #fda4af; }
    .tpl-actions { display: flex; gap: 8px; margin-top: auto; }
    .tpl-actions button { flex: 1; }
    .cms-split { display: grid; grid-template-columns: 1fr 1.15fr; gap: 16px; }
    @media (max-width: 860px) { .cms-split { grid-template-columns: 1fr; } }
    .cms-box {
      padding: 16px; border-radius: 12px; background: rgba(15, 23, 42, 0.65);
      border: 1px solid rgba(148, 163, 184, 0.14); display: flex; flex-direction: column; gap: 12px;
    }
    .cms-box-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
    .cms-box-head h4 { margin: 0; font-size: 14px; font-weight: 700; color: #f8fafc; }
    .panel-note { font-size: 11px; color: #7a9aaa; }
    .add-sec-row { display: flex; gap: 6px; }
    .cms-input, .cms-select {
      background: #020617; border: 1px solid rgba(148, 163, 184, 0.25); border-radius: 7px;
      padding: 6px 10px; font-size: 12px; color: #f8fafc; outline: none;
    }
    .cms-input:focus, .cms-select:focus { border-color: #22c55e; }
    .sec-list { display: flex; flex-direction: column; gap: 8px; }
    .sec-row {
      display: flex; align-items: center; gap: 8px; padding: 8px; border-radius: 8px;
      background: rgba(2, 6, 23, 0.65); border: 1px solid rgba(148, 163, 184, 0.12);
    }
    .sec-row.hidden-sec { opacity: 0.5; }
    .flex-1 { flex: 1; min-width: 0; }
    .sec-count { font-family: var(--font-mono); font-size: 11px; color: #64748b; white-space: nowrap; }
    .icon-btn {
      padding: 5px; border-radius: 6px; border: 1px solid rgba(148, 163, 184, 0.2);
      background: transparent; color: #cbd5e1; cursor: pointer;
    }
    .icon-btn:disabled { opacity: 0.35; cursor: not-allowed; }
    .filter-pills { display: flex; gap: 4px; }
    .filter-pills button {
      padding: 4px 9px; font-size: 11px; font-weight: 700; border-radius: 6px;
      border: 1px solid rgba(148, 163, 184, 0.2); background: transparent; color: #94a3b8; cursor: pointer;
    }
    .filter-pills button.active { background: rgba(34, 197, 94, 0.16); color: #4ade80; border-color: rgba(34, 197, 94, 0.35); }
    .target-row { display: flex; align-items: center; gap: 10px; font-size: 12px; color: #94a3b8; }
    .target-row select { flex: 1; }
    .widget-catalog { display: flex; flex-direction: column; gap: 8px; max-height: 330px; overflow-y: auto; padding-right: 4px; }
    .cat-item {
      display: flex; align-items: center; justify-content: space-between; gap: 12px;
      padding: 10px; border-radius: 9px; background: rgba(2, 6, 23, 0.6); border: 1px solid rgba(148, 163, 184, 0.12);
    }
    .cat-title-row { display: flex; align-items: center; gap: 7px; font-size: 13px; color: #f8fafc; }
    .cat-info p { margin: 3px 0 0; font-size: 11px; color: #94a3b8; }
    .cq-form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; }
    .cq-form-grid label { display: flex; flex-direction: column; gap: 5px; font-size: 12px; color: #94a3b8; }
    .cq-form-footer { display: flex; justify-content: flex-end; margin-top: 6px; }
    .cms-modal-footer {
      padding: 14px 22px; border-top: 1px solid rgba(148, 163, 184, 0.14);
      background: rgba(15, 23, 42, 0.75); display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
    }
    .footer-right { display: flex; align-items: center; gap: 10px; }
    .btn-primary, .btn-ghost {
      display: inline-flex; align-items: center; justify-content: center; gap: 6px;
      padding: 8px 14px; border-radius: 8px; font-size: 12px; font-weight: 700; cursor: pointer;
      transition: background 150ms ease, border-color 150ms ease;
    }
    .btn-primary {
      background: #16a34a; color: #ffffff; border: 1px solid #22c55e;
    }
    .btn-primary:hover:not(:disabled) { background: #15803d; }
    .btn-primary.sm, .btn-ghost.sm, .btn-added.sm { padding: 6px 10px; font-size: 11px; }
    .btn-added {
      display: inline-flex; align-items: center; justify-content: center; gap: 5px;
      border-radius: 8px; font-weight: 700; cursor: pointer;
      background: rgba(34, 197, 94, 0.16); color: #4ade80; border: 1px solid rgba(34, 197, 94, 0.45);
      transition: background 150ms ease;
    }
    .btn-added:hover { background: rgba(34, 197, 94, 0.24); }
    .preview-box { background: rgba(2, 6, 23, 0.72); border-color: rgba(56, 189, 248, 0.22); }
    .live-preview-grid {
      display: grid; grid-template-columns: repeat(12, minmax(0, 1fr)); gap: 8px;
      padding: 10px; border-radius: 10px; background: rgba(15, 23, 42, 0.55);
      border: 1px dashed rgba(148, 163, 184, 0.2);
    }
    .live-preview-item {
      padding: 8px 10px; border-radius: 8px; background: rgba(15, 23, 42, 0.92);
      border: 1px solid rgba(56, 189, 248, 0.28); display: flex; flex-direction: column; gap: 6px; min-width: 0;
    }
    .live-preview-item[data-svc='ndr'] { border-color: rgba(34, 197, 94, 0.4); }
    .live-preview-item[data-svc='siem'] { border-color: rgba(6, 182, 212, 0.4); }
    .live-preview-item[data-svc='edr'] { border-color: rgba(168, 85, 247, 0.45); }
    .live-preview-item[data-svc='xdr'] { border-color: rgba(245, 158, 11, 0.45); }
    .live-preview-item.just-added { box-shadow: 0 0 0 2px rgba(34, 197, 94, 0.45); }
    .lp-top { display: flex; align-items: center; justify-content: space-between; gap: 6px; }
    .lp-title { font-size: 11px; font-weight: 700; color: #f8fafc; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .lp-span { font-family: var(--font-mono); font-size: 10px; color: #7dd3fc; flex-shrink: 0; }
    .lp-actions { display: flex; align-items: center; gap: 4px; }
    .lp-actions button {
      padding: 2px 5px; border-radius: 4px; border: 1px solid rgba(148, 163, 184, 0.22);
      background: transparent; color: #cbd5e1; cursor: pointer;
    }
    .lp-actions button:disabled { opacity: 0.3; cursor: not-allowed; }
    .lp-actions .lp-remove { margin-left: auto; color: #fda4af; border-color: rgba(244, 63, 94, 0.3); }
    .lp-empty { grid-column: 1 / -1; text-align: center; font-size: 12px; color: #64748b; padding: 14px; }
    .btn-ghost {
      background: rgba(15, 23, 42, 0.8); color: #cbd5e1; border: 1px solid rgba(148, 163, 184, 0.25);
    }
    .btn-ghost:hover:not(:disabled) { border-color: rgba(255, 255, 255, 0.45); color: #ffffff; }
    button:disabled { opacity: 0.45; cursor: not-allowed; }
  `]
})
export class OverviewSettingsModalComponent {
  readonly layoutService = inject(OverviewLayoutService);
  readonly initialTab = input<'templates' | 'widgets' | 'custom'>('templates');
  readonly closed = output<void>();
  readonly saved = output<string>();
  readonly startVisualEdit = output<void>();

  SlidersIcon = SlidersHorizontal;
  XIcon = X;
  TemplateIcon = LayoutTemplate;
  LayersIcon = Layers;
  DbIcon = Database;
  PlusIcon = Plus;
  LockIcon = Lock;
  CheckIcon = Check;
  SparklesIcon = Sparkles;
  ResetIcon = RotateCcw;
  EyeIcon = Eye;
  EyeOffIcon = EyeOff;
  UpIcon = ArrowUp;
  DownIcon = ArrowDown;
  LeftIcon = ArrowLeft;
  RightIcon = ArrowRight;

  activeTab = signal<'templates' | 'widgets' | 'custom'>('templates');
  widgetFilter = signal<'all' | 'ndr' | 'siem' | 'edr'>('all');
  newSectionTitle = '';
  targetSectionId = signal('');
  lastAddedKey = signal<OverviewWidgetKey | null>(null);
  private addedTimer?: ReturnType<typeof setTimeout>;

  customDraft: CustomQueryConfig = {
    title: '',
    kind: 'top',
    source: 'alerts',
    field: 'rule_description',
    hours: 24,
    filter_field: '',
    filter_value: '',
    min_level: 0,
  };

  readonly singleTemplates = OVERVIEW_TEMPLATES.filter((t) => t.category === 'single');
  readonly combinedTemplates = OVERVIEW_TEMPLATES.filter((t) => t.category === 'combined');
  readonly recommendedId: OverviewTemplateId = this.layoutService.getRecommendedTemplateId();

  readonly workingLayout = computed(() => this.layoutService.activeLayout());
  readonly activeTemplateId = computed(() => this.workingLayout().templateId);

  readonly targetSection = computed(() => {
    const id = this.targetSectionId();
    const secs = this.workingLayout().sections;
    return secs.find((s) => s.id === id) ?? secs[0] ?? null;
  });

  readonly targetWidgetKeys = computed(() => {
    const sec = this.targetSection();
    return new Set<OverviewWidgetKey>(sec ? sec.widgets.map((w) => w.widgetKey) : []);
  });

  readonly filteredCatalog = computed(() => {
    const f = this.widgetFilter();
    return this.layoutService.availableWidgets().filter((w) => {
      if (w.key === 'custom.query') return false;
      return f === 'all' ? true : w.service === f;
    });
  });

  ngOnInit(): void {
    this.activeTab.set(this.initialTab());
    this.layoutService.enterEditMode();
    const firstSec = this.workingLayout().sections[0];
    if (firstSec) this.targetSectionId.set(firstSec.id);
  }

  isWidgetAdded(key: OverviewWidgetKey): boolean {
    return this.lastAddedKey() === key || this.targetWidgetKeys().has(key);
  }

  getWidgetTitle(key: OverviewWidgetKey): string {
    return OVERVIEW_WIDGET_REGISTRY[key]?.title || key;
  }

  getWidgetService(key: OverviewWidgetKey): string {
    return OVERVIEW_WIDGET_REGISTRY[key]?.service || 'xdr';
  }

  fieldsForSource(): string[] {
    return QUERY_FIELDS[this.customDraft.source];
  }

  onQuerySourceChange(): void {
    const fields = this.fieldsForSource();
    this.customDraft.field = fields[0];
    this.customDraft.filter_field = '';
    this.customDraft.filter_value = '';
  }

  applyAndCustomize(tpl: OverviewTemplateMeta): void {
    this.layoutService.applyTemplate(tpl.id, false);
    const firstSec = this.workingLayout().sections[0];
    if (firstSec) this.targetSectionId.set(firstSec.id);
    this.startVisualEdit.emit();
  }

  applyAndSave(tpl: OverviewTemplateMeta): void {
    this.layoutService.applyTemplate(tpl.id, true);
    this.saved.emit(`Applied "${tpl.name}" template`);
  }

  createSection(): void {
    if (!this.newSectionTitle.trim()) return;
    const id = this.layoutService.addSection(this.newSectionTitle.trim(), 'xdr');
    this.targetSectionId.set(id);
    this.newSectionTitle = '';
  }

  addBuiltInWidget(key: OverviewWidgetKey): void {
    const secId = this.targetSectionId() || this.workingLayout().sections[0]?.id;
    if (!secId) return;
    this.layoutService.addWidget(secId, key);
    this.lastAddedKey.set(key);
    if (this.addedTimer) clearTimeout(this.addedTimer);
    this.addedTimer = setTimeout(() => this.lastAddedKey.set(null), 2000);
  }

  addCustomQueryWidget(): void {
    const secId = this.targetSectionId() || this.workingLayout().sections[0]?.id;
    if (!secId) return;
    const title = this.customDraft.title.trim() || `${this.customDraft.source.toUpperCase()} ${this.customDraft.kind}`;
    this.layoutService.addWidget(secId, 'custom.query', { ...this.customDraft, title });
    this.customDraft.title = '';
    this.startVisualEdit.emit();
  }

  resetDefault(): void {
    this.layoutService.resetToRecommendedDefault();
    const firstSec = this.workingLayout().sections[0];
    if (firstSec) this.targetSectionId.set(firstSec.id);
  }

  enterVisualEditor(): void {
    this.startVisualEdit.emit();
  }

  saveAndClose(): void {
    this.layoutService.saveDraft();
    this.saved.emit('Overview layout saved');
  }
}
