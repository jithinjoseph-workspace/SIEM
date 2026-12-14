import { Component, computed, inject, input, output, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import {
  LucideAngularModule,
  X, LayoutTemplate, Layers, Plus, Lock, Check, Sparkles, RotateCcw, Eye, EyeOff, ArrowUp, ArrowDown, ArrowLeft, ArrowRight, SlidersHorizontal, Database, BarChart3, PieChart, LineChart
} from 'lucide-angular';
import {
  CustomChartConfig,
  CustomQueryConfig,
  OVERVIEW_TEMPLATES,
  OVERVIEW_WIDGET_REGISTRY,
  OverviewLayoutService,
  OverviewTemplateId,
  OverviewTemplateMeta,
  OverviewWidgetKey,
} from '../../../services/overview-layout/overview-layout.service';
import { ChartPreset, OverviewMetricService } from './widgets/overview-metric.service';
import { CustomChartWidgetComponent } from './widgets/custom-chart-widget';

const QUERY_FIELDS: Record<'alerts' | 'events' | 'network', string[]> = {
  alerts: ['agent_name', 'rule_id', 'rule_level', 'rule_description', 'mitre_tactic', 'mitre_technique', 'src_ip', 'dst_ip', 'user', 'location'],
  events: ['agent_id', 'source', 'location'],
  network: ['src_ip', 'dst_ip', 'dst_port', 'event_type', 'proto', 'source', 'sensor_id'],
};

@Component({
  selector: 'app-overview-settings-modal',
  standalone: true,
  imports: [CommonModule, FormsModule, LucideAngularModule, CustomChartWidgetComponent],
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
          <button type="button" class="cms-tab" [class.active]="activeTab() === 'charts'" (click)="activeTab.set('charts')">
            <lucide-icon [name]="BarChartIcon" class="w-4 h-4"></lucide-icon>
            Chart Builder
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
                        <span class="tpl-blk" [style.grid-column]="'span ' + blk"></span>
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
                        <span class="tpl-blk" [style.grid-column]="'span ' + blk"></span>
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

          @if (activeTab() === 'charts') {
            <div class="cms-split charts-studio">
              <div class="cms-box studio-controls">
                <div class="cms-box-head">
                  <div>
                    <span class="studio-step-eyebrow">Chart Studio</span>
                    <h4>Build Dual-Parameter Chart</h4>
                  </div>
                  <span class="studio-pill">NDR · SIEM · EDR</span>
                </div>

                @if (metricService.presets().length > 0) {
                  <div class="chart-presets">
                    <span class="preset-label">Popular Comparisons</span>
                    <div class="preset-chips">
                      @for (p of metricService.presets(); track p.label) {
                        <button
                          type="button"
                          class="preset-chip"
                          [class.active]="chartDraft().primaryMetric === p.primaryMetric && chartDraft().secondaryMetric === p.secondaryMetric"
                          (click)="applyChartPreset(p)">
                          <lucide-icon [name]="SparklesIcon" class="w-3 h-3"></lucide-icon> {{ p.label }}
                        </button>
                      }
                    </div>
                  </div>
                }

                <div class="chart-type-row">
                  <button type="button" class="chart-type-btn" [class.active]="chartDraft().chartType === 'bar'" (click)="patchChartDraft({ chartType: 'bar' })">
                    <div class="ct-icon bar"><lucide-icon [name]="BarChartIcon" class="w-4 h-4"></lucide-icon></div>
                    <strong>Bar Chart</strong>
                    <span>Compare totals</span>
                  </button>
                  <button type="button" class="chart-type-btn" [class.active]="chartDraft().chartType === 'pie'" (click)="patchChartDraft({ chartType: 'pie' })">
                    <div class="ct-icon pie"><lucide-icon [name]="PieChartIcon" class="w-4 h-4"></lucide-icon></div>
                    <strong>Pie / Donut</strong>
                    <span>Share &amp; ratio</span>
                  </button>
                  <button type="button" class="chart-type-btn" [class.active]="chartDraft().chartType === 'line'" (click)="patchChartDraft({ chartType: 'line' })">
                    <div class="ct-icon line"><lucide-icon [name]="LineChartIcon" class="w-4 h-4"></lucide-icon></div>
                    <strong>Line Chart</strong>
                    <span>Trend over time</span>
                  </button>
                </div>

                <div class="vs-picker-wrap">
                  <div class="vs-box param-a">
                    <span class="vs-tag">PARAMETER A · BASELINE</span>
                    <select [ngModel]="chartDraft().primaryMetric" (ngModelChange)="patchChartDraft({ primaryMetric: $event })" class="cms-select">
                      @for (m of metricService.availableMetrics(); track m.key) {
                        <option [value]="m.key">[{{ m.service | uppercase }}] {{ m.label }}</option>
                      }
                    </select>
                  </div>

                  <div class="vs-badge">VS</div>

                  <div class="vs-box param-b">
                    <span class="vs-tag">PARAMETER B · TARGET</span>
                    <select [ngModel]="chartDraft().secondaryMetric" (ngModelChange)="patchChartDraft({ secondaryMetric: $event })" class="cms-select">
                      @for (m of metricService.availableMetrics(); track m.key) {
                        <option [value]="m.key">[{{ m.service | uppercase }}] {{ m.label }}</option>
                      }
                    </select>
                  </div>
                </div>

                <div class="cq-form-grid">
                  <label>
                    <span>Chart Title</span>
                    <input type="text" [ngModel]="chartDraft().title" (ngModelChange)="patchChartDraft({ title: $event })" placeholder="e.g. Alerts vs Total Log Events" class="cms-input" />
                  </label>
                  <label>
                    <span>Place In Section</span>
                    <select [ngModel]="chartTargetSection()" (ngModelChange)="chartTargetSection.set($event)" class="cms-select">
                      @for (sec of workingLayout().sections; track sec.id) {
                        <option [value]="sec.id">{{ sec.title }}</option>
                      }
                      <option value="__new__">+ Create New Chart Section</option>
                    </select>
                  </label>
                  @if (chartTargetSection() === '__new__') {
                    <label>
                      <span>New Section Name</span>
                      <input type="text" [(ngModel)]="newChartSectionName" placeholder="e.g. Custom Analytics" class="cms-input" />
                    </label>
                  }
                  @if (chartDraft().chartType === 'pie') {
                    <label>
                      <span>Pie Calculation Mode</span>
                      <select [ngModel]="chartDraft().pieMode || 'subset'" (ngModelChange)="patchChartDraft({ pieMode: $event })" class="cms-select">
                        <option value="subset">Subset Share (B out of A)</option>
                        <option value="compare">Direct Comparison (A vs B)</option>
                      </select>
                    </label>
                  }
                </div>

                <div class="studio-footer-bar">
                  <label class="ratio-toggle">
                    <input type="checkbox" [ngModel]="chartDraft().showRatioBadge" (ngModelChange)="patchChartDraft({ showRatioBadge: $event })" />
                    <span>Show live B / A percentage badge</span>
                  </label>

                  @if (chartJustAdded()) {
                    <button type="button" class="btn-added" (click)="addCustomChart()">
                      <lucide-icon [name]="CheckIcon" class="w-4 h-4"></lucide-icon> Added! (Add Another)
                    </button>
                  } @else {
                    <button type="button" class="btn-vibrant" (click)="addCustomChart()">
                      <lucide-icon [name]="PlusIcon" class="w-4 h-4"></lucide-icon> Add Chart to Overview
                    </button>
                  }
                </div>
              </div>

              <div class="cms-box studio-preview-stage">
                <div class="cms-box-head">
                  <div class="live-preview-badge">
                    <span class="lp-dot"></span>
                    <span>LIVE PREVIEW</span>
                  </div>
                  <span class="panel-note">Interactive preview with real-time telemetry</span>
                </div>
                <div class="preview-stage-inner">
                  <app-custom-chart-widget [config]="chartDraft()"></app-custom-chart-widget>
                </div>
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
      background: rgba(0, 0, 0, 0.78); backdrop-filter: blur(6px);
      display: flex; align-items: center; justify-content: center; padding: 20px;
    }
    .cms-modal {
      width: min(1060px, 100%); max-height: 88vh;
      background: #08080C; border: 1px solid rgba(161, 161, 170, 0.22);
      border-radius: 14px; box-shadow: 0 24px 60px rgba(0, 0, 0, 0.85);
      display: flex; flex-direction: column; overflow: hidden; color: #E4E4E7;
    }
    .cms-modal-header {
      padding: 18px 22px; background: #0A0A0E; border-bottom: 1px solid rgba(161, 161, 170, 0.16);
      display: flex; align-items: center; justify-content: space-between; gap: 16px;
    }
    .cms-title-wrap { display: flex; align-items: center; gap: 12px; }
    .cms-title-icon {
      width: 40px; height: 40px; border-radius: 10px; display: grid; place-items: center;
      background: #1B162B; color: #D2BBFF; border: 1px solid rgba(124, 58, 237, 0.4);
    }
    .cms-modal-header h3 { margin: 0; font-size: 18px; font-weight: 700; color: #FFFFFF; }
    .cms-modal-header p { margin: 2px 0 0; font-size: 12px; color: #A1A1AA; }
    .cms-close-btn {
      padding: 6px; border-radius: 8px; border: 1px solid rgba(161, 161, 170, 0.22);
      background: #111116; color: #A1A1AA; cursor: pointer;
    }
    .cms-close-btn:hover { color: #FFFFFF; background: #1A1A22; border-color: rgba(212, 212, 216, 0.42); }
    .cms-tabs {
      display: flex; gap: 6px; padding: 10px 22px; background: #0A0A0E;
      border-bottom: 1px solid rgba(161, 161, 170, 0.14);
    }
    .cms-tab {
      display: inline-flex; align-items: center; gap: 7px; padding: 8px 14px; border-radius: 8px;
      font-size: 13px; font-weight: 600; color: #A1A1AA; background: transparent; border: 1px solid transparent; cursor: pointer;
      transition: background 140ms ease, color 140ms ease, border-color 140ms ease;
    }
    .cms-tab:hover:not(.active) {
      color: #FFFFFF; background: #14141A; border-color: rgba(161, 161, 170, 0.18);
    }
    .cms-tab.active {
      background: #6D28D9; color: #FFFFFF; border-color: #7C3AED;
    }
    .cms-modal-body { padding: 20px 22px; overflow-y: auto; flex: 1; display: flex; flex-direction: column; gap: 22px; background: #07070A; }
    .tpl-section-head { display: flex; align-items: baseline; justify-content: space-between; margin-bottom: 12px; gap: 12px; flex-wrap: wrap; }
    .tpl-section-head h4 { margin: 0; font-size: 13px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.08em; color: #FFFFFF; }
    .tpl-section-head span { font-size: 12px; color: #A1A1AA; }
    .tpl-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(290px, 1fr)); gap: 14px; }
    .tpl-card {
      padding: 14px; border-radius: 12px; background: #0D0D12;
      border: 1px solid rgba(161, 161, 170, 0.20); display: flex; flex-direction: column; gap: 12px;
      transition: border-color 140ms ease, background 140ms ease, transform 140ms ease;
    }
    .tpl-card:hover:not(.locked) { border-color: rgba(212, 212, 216, 0.42); background: #111117; transform: translateY(-1px); }
    .tpl-card.active { border-color: #7C3AED; background: #111018; box-shadow: 0 0 0 1px rgba(124, 58, 237, 0.35); }
    .tpl-card.locked { opacity: 0.55; }
    .tpl-preview {
      display: grid; grid-template-columns: repeat(12, 1fr); gap: 4px; padding: 8px;
      background: #07070A; border: 1px solid rgba(161, 161, 170, 0.14); border-radius: 8px; min-height: 44px;
    }
    .tpl-blk { height: 14px; border-radius: 3px; background: #16161D; border: 1px solid rgba(161, 161, 170, 0.24); }
    .tpl-card.active .tpl-blk { background: #1D182B; border-color: rgba(124, 58, 237, 0.45); }
    .tpl-name-row { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
    .tpl-name-row strong { font-size: 14px; color: #FFFFFF; margin-right: auto; }
    .tpl-meta p { margin: 6px 0 8px; font-size: 12px; color: #A1A1AA; line-height: 1.45; }
    .tpl-services { display: flex; gap: 5px; flex-wrap: wrap; }
    .svc-tag {
      font-family: var(--font-mono); font-size: 10px; font-weight: 700; padding: 2px 7px; border-radius: 5px;
      background: #14141C; color: #D4D4D8; border: 1px solid rgba(161, 161, 170, 0.24);
    }
    .tpl-pill {
      display: inline-flex; align-items: center; gap: 4px; font-size: 10px; font-weight: 700;
      padding: 2px 8px; border-radius: 999px; font-family: var(--font-mono);
    }
    .tpl-pill.rec { background: #1C1829; color: #D2BBFF; border: 1px solid rgba(124, 58, 237, 0.35); }
    .tpl-pill.current { background: #143322; color: #4ADE80; border: 1px solid rgba(74, 222, 128, 0.35); }
    .tpl-pill.lock { background: #2A1219; color: #FDA4AF; border: 1px solid rgba(244, 63, 94, 0.35); }
    .tpl-actions { display: flex; gap: 8px; margin-top: auto; }
    .tpl-actions button { flex: 1; }
    .tpl-actions .btn-primary {
      background: #1C1829; color: #F3EBFF; border: 1px solid rgba(124, 58, 237, 0.45);
    }
    .tpl-actions .btn-primary:hover:not(:disabled) {
      background: #6D28D9; color: #FFFFFF; border-color: #7C3AED;
    }
    .tpl-card.active .tpl-actions .btn-primary {
      background: #6D28D9; color: #FFFFFF; border-color: #7C3AED;
    }
    .cms-split { display: grid; grid-template-columns: 1fr 1.15fr; gap: 16px; }
    @media (max-width: 860px) { .cms-split { grid-template-columns: 1fr; } }
    .cms-box {
      padding: 16px; border-radius: 12px; background: #0D0D12;
      border: 1px solid rgba(161, 161, 170, 0.20); display: flex; flex-direction: column; gap: 12px;
    }
    .cms-box-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
    .cms-box-head h4 { margin: 0; font-size: 14px; font-weight: 700; color: #FFFFFF; }
    .panel-note { font-size: 11px; color: #A1A1AA; }
    .add-sec-row { display: flex; gap: 6px; }
    .cms-input, .cms-select {
      background: #08080C; border: 1px solid rgba(161, 161, 170, 0.24); border-radius: 7px;
      padding: 6px 10px; font-size: 12px; color: #F4F4F5; outline: none;
    }
    .cms-input:focus, .cms-select:focus { border-color: #7C3AED; }
    .sec-list { display: flex; flex-direction: column; gap: 8px; }
    .sec-row {
      display: flex; align-items: center; gap: 8px; padding: 8px; border-radius: 8px;
      background: #08080C; border: 1px solid rgba(161, 161, 170, 0.16);
    }
    .sec-row.hidden-sec { opacity: 0.5; }
    .flex-1 { flex: 1; min-width: 0; }
    .sec-count { font-family: var(--font-mono); font-size: 11px; color: #A1A1AA; white-space: nowrap; }
    .icon-btn {
      padding: 5px; border-radius: 6px; border: 1px solid rgba(161, 161, 170, 0.22);
      background: #121218; color: #D4D4D8; cursor: pointer;
    }
    .icon-btn:hover:not(:disabled) { background: #1A1A22; color: #FFFFFF; border-color: rgba(212, 212, 216, 0.42); }
    .icon-btn:disabled { opacity: 0.35; cursor: not-allowed; }
    .filter-pills { display: flex; gap: 4px; }
    .filter-pills button {
      padding: 4px 9px; font-size: 11px; font-weight: 700; border-radius: 6px;
      border: 1px solid rgba(161, 161, 170, 0.22); background: #121218; color: #A1A1AA; cursor: pointer;
    }
    .filter-pills button:hover:not(.active) { color: #FFFFFF; background: #1A1A22; }
    .filter-pills button.active { background: #6D28D9; color: #FFFFFF; border-color: #7C3AED; }
    .target-row { display: flex; align-items: center; gap: 10px; font-size: 12px; color: #A1A1AA; }
    .target-row select { flex: 1; }
    .widget-catalog { display: flex; flex-direction: column; gap: 8px; max-height: 330px; overflow-y: auto; padding-right: 4px; }
    .cat-item {
      display: flex; align-items: center; justify-content: space-between; gap: 12px;
      padding: 10px; border-radius: 9px; background: #08080C; border: 1px solid rgba(161, 161, 170, 0.16);
    }
    .cat-title-row { display: flex; align-items: center; gap: 7px; font-size: 13px; color: #FFFFFF; }
    .cat-info p { margin: 3px 0 0; font-size: 11px; color: #A1A1AA; }
    .cq-form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; }
    .cq-form-grid label { display: flex; flex-direction: column; gap: 5px; font-size: 12px; color: #A1A1AA; }
    .cq-form-footer { display: flex; justify-content: flex-end; margin-top: 6px; }
    .cms-modal-footer {
      padding: 14px 22px; border-top: 1px solid rgba(161, 161, 170, 0.16);
      background: #0A0A0E; display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
    }
    .footer-right { display: flex; align-items: center; gap: 10px; }
    .btn-primary, .btn-ghost {
      display: inline-flex; align-items: center; justify-content: center; gap: 6px;
      padding: 8px 14px; border-radius: 8px; font-size: 12px; font-weight: 700; cursor: pointer;
      transition: background 150ms ease, border-color 150ms ease, color 150ms ease;
    }
    .btn-primary {
      background: #6D28D9; color: #FFFFFF; border: 1px solid #7C3AED;
    }
    .btn-primary:hover:not(:disabled) { background: #5B21B6; border-color: #8B5CF6; }
    .btn-primary.sm, .btn-ghost.sm, .btn-added.sm { padding: 6px 10px; font-size: 11px; }
    .btn-added {
      display: inline-flex; align-items: center; justify-content: center; gap: 5px;
      border-radius: 8px; font-weight: 700; cursor: pointer;
      background: #1C1829; color: #D2BBFF; border: 1px solid rgba(124, 58, 237, 0.45);
      transition: background 150ms ease;
    }
    .btn-added:hover { background: #261F3D; }
    .preview-box { background: #0A0A0E; border-color: rgba(161, 161, 170, 0.20); }
    .live-preview-grid {
      display: grid; grid-template-columns: repeat(12, minmax(0, 1fr)); gap: 8px;
      padding: 10px; border-radius: 10px; background: #07070A;
      border: 1px dashed rgba(161, 161, 170, 0.22);
    }
    .live-preview-item {
      padding: 8px 10px; border-radius: 8px; background: #111117;
      border: 1px solid rgba(161, 161, 170, 0.22); display: flex; flex-direction: column; gap: 6px; min-width: 0;
    }
    .live-preview-item.just-added { border-color: #7C3AED; box-shadow: 0 0 0 1px rgba(124, 58, 237, 0.4); }
    .lp-top { display: flex; align-items: center; justify-content: space-between; gap: 6px; }
    .lp-title { font-size: 11px; font-weight: 700; color: #FFFFFF; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .lp-span { font-family: var(--font-mono); font-size: 10px; color: #A1A1AA; flex-shrink: 0; }
    .lp-actions { display: flex; align-items: center; gap: 4px; }
    .lp-actions button {
      padding: 2px 5px; border-radius: 4px; border: 1px solid rgba(161, 161, 170, 0.22);
      background: #181820; color: #D4D4D8; cursor: pointer;
    }
    .lp-actions button:disabled { opacity: 0.3; cursor: not-allowed; }
    .lp-actions .lp-remove { margin-left: auto; color: #FDA4AF; border-color: rgba(244, 63, 94, 0.3); }
    .lp-empty { grid-column: 1 / -1; text-align: center; font-size: 12px; color: #71717A; padding: 14px; }
    .chart-presets { display: flex; flex-direction: column; gap: 7px; }
    .preset-label { font-size: 11px; color: #A1A1AA; font-family: var(--font-mono); text-transform: uppercase; letter-spacing: 0.08em; }
    .preset-chips { display: flex; flex-wrap: wrap; gap: 7px; }
    .preset-chip {
      display: inline-flex; align-items: center; gap: 5px; padding: 6px 11px; border-radius: 999px;
      font-size: 11px; font-weight: 600; background: #14141B;
      color: #D4D4D8; border: 1px solid rgba(161, 161, 170, 0.22); cursor: pointer;
      transition: background 140ms ease, border-color 140ms ease, color 140ms ease;
    }
    .preset-chip:hover:not(.active) {
      background: #1C1C26; border-color: rgba(212, 212, 216, 0.42); color: #FFFFFF;
    }
    .preset-chip.active {
      background: #6D28D9; border-color: #7C3AED; color: #FFFFFF;
    }
    .studio-controls {
      background: #0D0D12;
      border-color: rgba(161, 161, 170, 0.20);
    }
    .studio-step-eyebrow {
      display: block; font-family: var(--font-mono); font-size: 10px; font-weight: 800;
      letter-spacing: 0.14em; text-transform: uppercase; color: #A78BFA; margin-bottom: 2px;
    }
    .studio-pill {
      font-family: var(--font-mono); font-size: 10px; font-weight: 700; padding: 3px 8px;
      border-radius: 999px; background: #1C1829; color: #D2BBFF;
      border: 1px solid rgba(124, 58, 237, 0.35);
    }
    .chart-type-row { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; }
    .chart-type-btn {
      display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 4px;
      padding: 12px 8px; border-radius: 11px; border: 1px solid rgba(161, 161, 170, 0.20);
      background: #08080C; color: #D4D4D8; cursor: pointer;
      transition: border-color 150ms ease, background 150ms ease, transform 150ms ease;
    }
    .chart-type-btn strong { font-size: 12px; color: #FFFFFF; }
    .chart-type-btn span { font-size: 10px; color: #A1A1AA; }
    .chart-type-btn:hover:not(.active) { border-color: rgba(212, 212, 216, 0.42); background: #121218; transform: translateY(-1px); }
    .chart-type-btn.active {
      background: #1B162B;
      border-color: #7C3AED;
    }
    .ct-icon {
      width: 30px; height: 30px; border-radius: 8px; display: grid; place-items: center; margin-bottom: 2px;
      background: #14141C; color: #D4D4D8; border: 1px solid rgba(161, 161, 170, 0.20);
    }
    .chart-type-btn.active .ct-icon { background: #6D28D9; color: #FFFFFF; border-color: #7C3AED; }
    .vs-picker-wrap {
      display: grid; grid-template-columns: 1fr auto 1fr; align-items: center; gap: 8px;
    }
    @media (max-width: 640px) { .vs-picker-wrap { grid-template-columns: 1fr; } }
    .vs-box {
      display: flex; flex-direction: column; gap: 6px; padding: 10px; border-radius: 10px;
      background: #08080C; border: 1px solid rgba(161, 161, 170, 0.20);
    }
    .vs-box.param-a { border-left: 3px solid #7C3AED; }
    .vs-box.param-b { border-left: 3px solid #A1A1AA; }
    .vs-tag { font-family: var(--font-mono); font-size: 10px; font-weight: 700; color: #A1A1AA; letter-spacing: 0.06em; }
    .vs-badge {
      width: 30px; height: 30px; border-radius: 999px; display: grid; place-items: center;
      font-family: var(--font-mono); font-size: 10px; font-weight: 800;
      background: #6D28D9; color: #FFFFFF; border: 1px solid #7C3AED;
      margin-inline: auto;
    }
    .studio-footer-bar {
      display: flex; align-items: center; justify-content: space-between; gap: 12px;
      flex-wrap: wrap; padding-top: 8px; border-top: 1px solid rgba(161, 161, 170, 0.14);
    }
    .btn-vibrant {
      display: inline-flex; align-items: center; justify-content: center; gap: 7px;
      padding: 9px 16px; border-radius: 8px; font-size: 12px; font-weight: 700; cursor: pointer;
      color: #FFFFFF; border: 1px solid #7C3AED;
      background: #6D28D9;
      transition: background 150ms ease, border-color 150ms ease, transform 150ms ease;
    }
    .btn-vibrant:hover { background: #5B21B6; border-color: #8B5CF6; transform: translateY(-1px); }
    .studio-preview-stage {
      background: #08080C;
      border-color: rgba(161, 161, 170, 0.20);
    }
    .live-preview-badge {
      display: inline-flex; align-items: center; gap: 7px;
      font-family: var(--font-mono); font-size: 11px; font-weight: 800;
      letter-spacing: 0.1em; color: #D2BBFF;
    }
    .lp-dot {
      width: 8px; height: 8px; border-radius: 999px; background: #7C3AED;
    }
    .preview-stage-inner {
      flex: 1; display: flex; flex-direction: column; min-height: 300px;
    }
    .ratio-toggle {
      display: inline-flex; align-items: center; gap: 8px; font-size: 12px; color: #D4D4D8; cursor: pointer;
    }
    .btn-ghost {
      background: #121218; color: #D4D4D8; border: 1px solid rgba(161, 161, 170, 0.22);
    }
    .btn-ghost:hover:not(:disabled) { background: #1A1A22; border-color: rgba(212, 212, 216, 0.42); color: #FFFFFF; }
    button:disabled { opacity: 0.45; cursor: not-allowed; }
  `]
})
export class OverviewSettingsModalComponent {
  readonly layoutService = inject(OverviewLayoutService);
  readonly metricService = inject(OverviewMetricService);
  readonly initialTab = input<'templates' | 'widgets' | 'custom' | 'charts'>('templates');
  readonly closed = output<void>();
  readonly saved = output<string>();
  readonly startVisualEdit = output<void>();

  SlidersIcon = SlidersHorizontal;
  XIcon = X;
  TemplateIcon = LayoutTemplate;
  LayersIcon = Layers;
  DbIcon = Database;
  BarChartIcon = BarChart3;
  PieChartIcon = PieChart;
  LineChartIcon = LineChart;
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

  activeTab = signal<'templates' | 'widgets' | 'custom' | 'charts'>('templates');
  widgetFilter = signal<'all' | 'ndr' | 'siem' | 'edr'>('all');
  newSectionTitle = '';
  targetSectionId = signal('');
  lastAddedKey = signal<OverviewWidgetKey | null>(null);
  chartTargetSection = signal('');
  newChartSectionName = 'Custom Analytics';
  chartJustAdded = signal(false);
  chartDraft = signal<CustomChartConfig>({
    title: '',
    chartType: 'pie',
    primaryMetric: 'siem.total_events',
    secondaryMetric: 'siem.total_alerts',
    pieMode: 'subset',
    showRatioBadge: true,
  });
  private addedTimer?: ReturnType<typeof setTimeout>;
  private chartAddedTimer?: ReturnType<typeof setTimeout>;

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
    this.metricService.ensureLoaded();
    const firstSec = this.workingLayout().sections[0];
    if (firstSec) {
      this.targetSectionId.set(firstSec.id);
      this.chartTargetSection.set(firstSec.id);
    }
    const avail = this.metricService.availableMetrics();
    if (avail.length >= 2) {
      const preset = this.metricService.presets()[0];
      if (preset) {
        this.applyChartPreset(preset);
      } else {
        this.chartDraft.update((d) => ({ ...d, primaryMetric: avail[0].key, secondaryMetric: avail[1].key }));
      }
    }
  }

  patchChartDraft(patch: Partial<CustomChartConfig>): void {
    this.chartDraft.update((d) => ({ ...d, ...patch }));
  }

  applyChartPreset(preset: ChartPreset): void {
    this.chartDraft.set({
      title: preset.label,
      chartType: preset.chartType,
      primaryMetric: preset.primaryMetric,
      secondaryMetric: preset.secondaryMetric,
      pieMode: preset.pieMode,
      showRatioBadge: true,
    });
  }

  addCustomChart(): void {
    let secId = this.chartTargetSection() || this.workingLayout().sections[0]?.id;
    if (secId === '__new__') {
      secId = this.layoutService.addSection(this.newChartSectionName.trim() || 'Custom Analytics', 'xdr');
      this.chartTargetSection.set(secId);
    }
    if (!secId) return;
    const cfg = this.chartDraft();
    const pm = this.metricService.getMetricMeta(cfg.primaryMetric)?.label || 'Parameter A';
    const sm = this.metricService.getMetricMeta(cfg.secondaryMetric)?.label || 'Parameter B';
    const title = cfg.title.trim() || `${sm} vs ${pm}`;
    this.layoutService.addWidget(secId, 'custom.chart', undefined, { ...cfg, title });
    this.chartJustAdded.set(true);
    if (this.chartAddedTimer) clearTimeout(this.chartAddedTimer);
    this.chartAddedTimer = setTimeout(() => this.chartJustAdded.set(false), 2200);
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
    this.layoutService.enterEditMode();
    this.startVisualEdit.emit();
  }

  saveAndClose(): void {
    this.layoutService.saveDraft();
    this.saved.emit('Overview layout saved');
  }
}
