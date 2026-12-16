import {
  AfterViewInit, ChangeDetectionStrategy, ChangeDetectorRef, Component, ElementRef, EventEmitter,
  Input, NgZone, OnDestroy, OnInit, Output, ViewChild, ViewEncapsulation,
} from '@angular/core';
import { CommonModule } from '@angular/common';
import { HttpClient } from '@angular/common/http';
import {
  LucideAngularModule, Building2, Database, Filter, Globe, Maximize2, Minimize2, Network, Radio,
  RotateCcw, ShieldAlert, ZoomIn, ZoomOut,
} from 'lucide-angular';
import { Subject, Subscription, catchError, debounceTime, of, switchMap } from 'rxjs';
import * as d3 from 'd3';
import * as topojson from 'topojson-client';
import { Api } from '../../../services/api/api';
import { reportRxjsError } from '../../../services/error-reporter/error-reporter';
import { addGlowFilter, getOrCreateTooltip, positionTooltip } from './d3-helpers';

const FEED_NAMES: Record<string, string> = {
  threatfox: 'ThreatFox', urlhaus: 'URLhaus', feodo: 'Feodo Tracker', spamhaus_drop: 'Spamhaus DROP', abuseipdb: 'AbuseIPDB', otx: 'AlienVault OTX',
};
const feedName = (tag: string) => tag.replace(/^\w+/, w => FEED_NAMES[w] || w);
const REFRESH_MS = 5 * 60_000;
const MAX_ROWS = 500;

export interface RelayHub {
  id: string;
  name: string;
  city: string;
  region: string;
  flag: string;
  lat: number;
  lon: number;
  status: 'Operational' | 'Synchronized' | 'Degraded';
  throughput: string;
  latency: string;
  loadPercent: number;
  attackCount?: number;
}

export interface OrgLeaderboardItem {
  id: string;
  name: string;
  flag: string;
  region: string;
  userCount: number;
  percentage: number;
  status: string;
}

export interface ThreatIntelTableItem {
  ip: string;
  country: string;
  code: string;
  flag: string;
  lat: number;
  lon: number;
  dispLat?: number;
  dispLon?: number;
  /** listed IPs of its country */
  hits: number;
  feed: string;
  threatType: string;
}

/** Where the threat feeds' malicious IPs are, as a map or a globe, with their table: the super admin
 *  and the tenant admin overview. */
@Component({
  selector: 'app-threat-landscape',
  standalone: true,
  changeDetection: ChangeDetectionStrategy.Default,
  // D3 draws elements Angular does not know
  encapsulation: ViewEncapsulation.None,
  imports: [CommonModule, LucideAngularModule],
  templateUrl: './threat-landscape.html',
  styleUrl: './threat-landscape.css',
})
export class ThreatLandscape implements OnInit, AfterViewInit, OnDestroy {
  /** Super admin only: also reads the figures of every tenant. */
  @Input() allTenants = false;
  /** The second tab of the side card; none without it. */
  @Input() orgs: OrgLeaderboardItem[] | null = null;
  @Output() modeChange = new EventEmitter<'map' | 'globe'>();

  @ViewChild('globalGlobe') globalGlobe?: ElementRef<HTMLDivElement>;
  @ViewChild('worldMapContainer') worldMapContainer?: ElementRef<HTMLDivElement>;

  BuildingIcon    = Building2;
  DatabaseIcon    = Database;
  FilterIcon      = Filter;
  GlobeIcon       = Globe;
  MaximizeIcon    = Maximize2;
  MinimizeIcon    = Minimize2;
  NetworkIcon     = Network;
  RadioIcon       = Radio;
  RotateCcwIcon   = RotateCcw;
  ShieldAlertIcon = ShieldAlert;
  ZoomInIcon      = ZoomIn;
  ZoomOutIcon     = ZoomOut;

  isMapExpanded = false;
  activeRegionFilter: 'all' | 'eu' | 'apac' | 'americas' | 'mea' = 'all';
  private d3WorldMapZoom: any = null;
  private d3WorldMapSvg: any = null;
  private mapProjection: any = null;

  threatCountries: any[] = [];
  sideCardTab: 'threat' | 'orgs' = 'threat';
  threatIntelItems: ThreatIntelTableItem[] = [];
  filteredThreatIntelItems: ThreatIntelTableItem[] = [];
  threatSearchQuery = '';
  totalThreatIps = 0;
  /** every IP and range the feeds list; the table and the map hold some of each country's */
  listedTotal = 0;
  /** how many of them match the search, once the server has looked through all */
  matchTotal: number | null = null;
  feeds: string[] = [];
  private search$ = new Subject<string>();
  private searching?: Subscription;
  private refreshTimer?: ReturnType<typeof setInterval>;
  private lastMap = '';
  loadState: 'loading' | 'done' | 'error' = 'loading';
  /** where the signed-in person is, [lon, lat]: the lines end here; none are drawn when it is unknown */
  private home: [number, number] | null = null;
  private targetGlobeRot: [number, number, number] | null = null;
  private globeScale = 1.0;
  private targetGlobeScale = 1.0;

  fabricMode: 'map' | 'globe' = 'map';
  selectedRelay: RelayHub | null = null;
  relayHubs: RelayHub[] = [];

  private globeAnimationFrame: number | null = null;
  private cachedWorldData: any = null;
  private resizeObserver: ResizeObserver | null = null;
  private resizeTimeout: ReturnType<typeof setTimeout> | null = null;

  trackByIp = (_: number, item: { ip: string }) => item.ip;

  constructor(
    private api: Api,
    private http: HttpClient,
    private cdr: ChangeDetectorRef,
    private zone: NgZone,
    private host: ElementRef<HTMLElement>,
  ) {}

  ngOnInit() {
    this.loadWorldData();
    this.loadHome();
    this.load();
    this.searching = this.search$.pipe(
      debounceTime(300),
      switchMap(q => this.api.getThreatIntelMap(q).pipe(catchError(e => { reportRxjsError(e); return of(null); }))),
    ).subscribe(d => this.showFound(d));
    this.refreshTimer = setInterval(() => { if (!document.hidden) this.load(); }, REFRESH_MS);
  }

  ngAfterViewInit() {
    this.draw();
    this.resizeObserver = new ResizeObserver(() => {
      if (this.resizeTimeout) clearTimeout(this.resizeTimeout);
      this.resizeTimeout = setTimeout(() => this.draw(), 120);
    });
    this.resizeObserver.observe(this.host.nativeElement);
    document.addEventListener('visibilitychange', this.handleVisibilityChange);
  }

  ngOnDestroy() {
    this.searching?.unsubscribe();
    clearInterval(this.refreshTimer);
    this.resizeObserver?.disconnect();
    if (this.resizeTimeout) clearTimeout(this.resizeTimeout);
    document.removeEventListener('visibilitychange', this.handleVisibilityChange);
    this.destroyGlobalGlobe();
    d3.select('body').select('.cyber-d3-tooltip').remove();
  }

  // a tab in the background must not keep the globe turning
  private handleVisibilityChange = () => {
    if (document.hidden) this.destroyGlobalGlobe();
    else if (this.fabricMode === 'globe') this.initGlobalGlobe();
  };

  private draw() {
    if (this.fabricMode === 'map') this.initWorldMap();
    else this.initGlobalGlobe();
  }

  // by the browser's time zone, as on the Sessions page: no permission prompt, and right behind a private address
  private loadHome() {
    this.http.get<Record<string, [number, number, string]>>('/assets/timezones.json').subscribe({
      next: zones => {
        const z = zones[Intl.DateTimeFormat().resolvedOptions().timeZone];
        if (!z) return;
        this.home = [z[1], z[0]];
        this.draw();
      },
      error: reportRxjsError,
    });
  }

  /** the globe turned to the signed-in person's side */
  private homeRotation(): [number, number, number] {
    return this.home ? [-this.home[0], -this.home[1] * 0.75, 0] : [-20, -15, 0];
  }

  load() {
    this.api.getThreatIntelMap().subscribe({
      next: (data: any) => {
        const countries = data?.countries || [];
        this.loadState = 'done';
        if (!countries.length && this.allTenants) return this.loadFallbackTrafficMap();
        // nothing new in the feeds: leave the map where the person moved it
        const map = JSON.stringify(countries);
        if (countries.length && map === this.lastMap) return;
        this.lastMap = map;
        this.threatCountries = countries;
        this.listedTotal = countries.reduce((n: number, c: any) => n + (Number(c.ip_count) || 0), 0);
        this.feeds = [...new Set<string>(countries.flatMap((c: any) => (c.attacks || []).map((a: any) => feedName(a.tag.replace(' (ranges)', '')))))].sort();
        this.buildThreatIntelItems(countries);
        if (!this.allTenants) this.totalThreatIps = this.listedTotal;
        this.updateRelayHubsFromRealData();
        this.draw();
        this.cdr.detectChanges();
      },
      error: (e: unknown) => {
        this.loadState = 'error';
        if (this.allTenants) return this.loadFallbackTrafficMap();
        reportRxjsError(e);
        this.cdr.detectChanges();
      },
    });
    if (!this.allTenants) return;
    this.api.getThreatIntelAllTenants().subscribe({
      next: (data: any) => {
        this.totalThreatIps = Number(data?.total_malicious_ips) || 0;
        this.cdr.detectChanges();
      },
      error: reportRxjsError,
    });
  }

  // Platform-wide, the super admin only: the alerts' countries when no feed has any
  private loadFallbackTrafficMap() {
    this.api.getThreatMapAllTenants().subscribe({
      next: (data: any) => {
        this.threatCountries = data?.countries || [];
        this.updateRelayHubsFromRealData();
        this.draw();
        this.cdr.detectChanges();
      },
      error: () => { this.relayHubs = []; },
    });
  }

  setFabricMode(mode: 'map' | 'globe') {
    if (this.fabricMode === mode) return;
    this.fabricMode = mode;
    this.cdr.detectChanges();
    this.modeChange.emit(mode);

    setTimeout(() => {
      if (mode === 'globe') {
        this.initGlobalGlobe();
      } else {
        this.destroyGlobalGlobe();
        if (this.cachedWorldData) {
          this.initWorldMap();
        } else {
          this.loadWorldData();
        }
      }
    }, 50);
  }

  buildThreatIntelItems(countries: any[]) {
    this.threatIntelItems = this.itemsOf(countries);
    this.filterThreatIntelItems();
  }

  private itemsOf(countries: any[]): ThreatIntelTableItem[] {
    const items: ThreatIntelTableItem[] = [];
    countries.forEach(c => {
      const flag = this.countryFlag(c.code);
      const ips: string[] = c.ips || [];
      const baseLat = Number(c.lat) || 0;
      const baseLon = Number(c.lon) || 0;
      const countryHits = Number(c.hit_count || c.count || c.ip_count || 1);

      if (ips.length > 0) {
        ips.forEach((ip, idx) => {
          let dispLat = baseLat;
          let dispLon = baseLon;
          if (idx > 0) {
            const angle = idx * 2.39996; // Golden angle dispersion
            const rad = 0.5 + Math.sqrt(idx) * 0.45;
            const dLat = Math.sin(angle) * rad;
            const cosL = Math.max(0.2, Math.cos((baseLat * Math.PI) / 180));
            const dLon = (Math.cos(angle) * rad) / cosL;
            dispLat = Math.max(-75, Math.min(75, baseLat + dLat));
            dispLon = ((baseLon + dLon + 180) % 360) - 180;
          }

          items.push({
            ip,
            country: c.country,
            code: c.code,
            flag,
            lat: baseLat,
            lon: baseLon,
            dispLat: Math.round(dispLat * 1000) / 1000,
            dispLon: Math.round(dispLon * 1000) / 1000,
            hits: countryHits,
            feed: feedName(c.ip_tags?.[idx] || c.attacks?.[0]?.tag || 'Threat feed'),
            threatType: 'Known Malicious IP',
          });
        });
      } else {
        items.push({
          ip: `${c.country} Attack Range`,
          country: c.country,
          code: c.code,
          flag,
          lat: baseLat,
          lon: baseLon,
          dispLat: baseLat,
          dispLon: baseLon,
          hits: countryHits,
          feed: 'Global Threat Feed',
          threatType: 'Inbound Threat Attacker',
        });
      }
    });

    return items.sort((a, b) => b.hits - a.hits);
  }

  onThreatSearch(event: Event) {
    this.threatSearchQuery = (event.target as HTMLInputElement).value || '';
    this.filterThreatIntelItems();
  }

  filterThreatIntelItems() {
    const q = this.threatSearchQuery.trim().toLowerCase();
    this.matchTotal = null;
    if (!q) {
      this.filteredThreatIntelItems = [...this.threatIntelItems];
    } else {
      this.filteredThreatIntelItems = this.threatIntelItems.filter(item =>
        item.ip.toLowerCase().includes(q) ||
        (' ' + item.country.toLowerCase()).includes(' ' + q) ||
        item.code.toLowerCase() === q ||
        item.feed.toLowerCase().includes(q)
      );
      this.search$.next(q);
    }
    this.cdr.detectChanges();
  }

  /** The server's answer, for the search that is still in the box. */
  private showFound(d: any) {
    if (!d || d.q !== this.threatSearchQuery.trim().toLowerCase()) return;
    this.filteredThreatIntelItems = this.itemsOf(d.countries || []).slice(0, MAX_ROWS);
    this.matchTotal = Number(d.total) || 0;
    this.cdr.detectChanges();
  }

  animateGlobeTo(lon: number, lat: number) {
    const targetLon = -lon;
    const targetLat = Math.max(-65, Math.min(65, -lat * 0.75));
    this.targetGlobeRot = [targetLon, targetLat, 0];
  }

  focusRegion(region: 'all' | 'eu' | 'apac' | 'americas' | 'mea') {
    this.activeRegionFilter = region;
    this.threatSearchQuery = '';
    this.matchTotal = null;
    this.filterThreatIntelByRegion(region);

    if (this.fabricMode === 'globe') {
      if (region === 'eu') {
        this.targetGlobeRot = [-15, -50, 0];
        this.targetGlobeScale = 2.4;
      } else if (region === 'apac') {
        this.targetGlobeRot = [-105, -20, 0];
        this.targetGlobeScale = 2.2;
      } else if (region === 'americas') {
        this.targetGlobeRot = [75, -15, 0];
        this.targetGlobeScale = 1.8;
      } else if (region === 'mea') {
        this.targetGlobeRot = [-40, -22, 0];
        this.targetGlobeScale = 2.4;
      } else {
        this.targetGlobeRot = this.homeRotation();
        this.targetGlobeScale = 1.0;
      }
      this.cdr.detectChanges();
      return;
    }

    if (!this.d3WorldMapSvg || !this.d3WorldMapZoom) return;

    const el = this.worldMapContainer?.nativeElement;
    const width = el?.clientWidth || 740;
    const height = el?.clientHeight || 460;

    let center: [number, number] = [12, 20];
    let scale = 1;

    if (region === 'eu') {
      center = [15, 52];
      scale = 3.2;
    } else if (region === 'apac') {
      center = [105, 20];
      scale = 2.4;
    } else if (region === 'americas') {
      center = [-75, 12];
      scale = 1.8;
    } else if (region === 'mea') {
      center = [42, 22];
      scale = 2.8;
    } else {
      center = [12, 20];
      scale = 1;
    }

    const xy = this.mapProjection ? this.mapProjection(center) : [width / 2, height / 2];
    if (!xy) return;

    const tX = width / 2 - xy[0] * scale;
    const tY = height / 2 - xy[1] * scale;

    const transform = d3.zoomIdentity.translate(tX, tY).scale(scale);
    this.d3WorldMapSvg.transition().duration(750).ease(d3.easeCubicOut)
      .call(this.d3WorldMapZoom.transform as any, transform);

    this.cdr.detectChanges();
  }

  filterThreatIntelByRegion(region: 'all' | 'eu' | 'apac' | 'americas' | 'mea') {
    if (region === 'all') {
      this.filterThreatIntelItems();
      return;
    }
    const euCodes = new Set(['DE', 'GB', 'FR', 'NL', 'PL', 'RO', 'BG', 'ES', 'IT', 'SE', 'FI', 'IE', 'PT', 'TR', 'UA', 'RU', 'AT', 'CH', 'BE', 'CZ', 'GR', 'HU', 'DK', 'NO']);
    const apacCodes = new Set(['IN', 'PK', 'CN', 'JP', 'KR', 'SG', 'TH', 'VN', 'ID', 'MY', 'AU', 'NZ', 'KH', 'TW', 'HK', 'NP', 'PH', 'BD']);
    const americasCodes = new Set(['US', 'CA', 'MX', 'BR', 'AR', 'CO', 'CL', 'PE', 'VE', 'EC', 'PA', 'UY', 'CR']);
    const meaCodes = new Set(['AE', 'SA', 'IR', 'IL', 'EG', 'ZA', 'NG', 'KE', 'MZ', 'TN', 'PS', 'QA', 'KW', 'OM']);

    let targetSet = euCodes;
    if (region === 'apac') targetSet = apacCodes;
    else if (region === 'americas') targetSet = americasCodes;
    else if (region === 'mea') targetSet = meaCodes;

    this.filteredThreatIntelItems = this.threatIntelItems.filter(item =>
      targetSet.has(item.code.toUpperCase())
    );
    this.cdr.detectChanges();
  }

  getRegionCount(region: 'all' | 'eu' | 'apac' | 'americas' | 'mea'): number {
    if (region === 'all') return this.relayHubs.length;
    const euCodes = new Set(['DE', 'GB', 'FR', 'NL', 'PL', 'RO', 'BG', 'ES', 'IT', 'SE', 'FI', 'IE', 'PT', 'TR', 'UA', 'RU', 'AT', 'CH', 'BE', 'CZ', 'GR', 'HU', 'DK', 'NO']);
    const apacCodes = new Set(['IN', 'PK', 'CN', 'JP', 'KR', 'SG', 'TH', 'VN', 'ID', 'MY', 'AU', 'NZ', 'KH', 'TW', 'HK', 'NP', 'PH', 'BD']);
    const americasCodes = new Set(['US', 'CA', 'MX', 'BR', 'AR', 'CO', 'CL', 'PE', 'VE', 'EC', 'PA', 'UY', 'CR']);
    const meaCodes = new Set(['AE', 'SA', 'IR', 'IL', 'EG', 'ZA', 'NG', 'KE', 'MZ', 'TN', 'PS', 'QA', 'KW', 'OM']);

    let targetSet = euCodes;
    if (region === 'apac') targetSet = apacCodes;
    else if (region === 'americas') targetSet = americasCodes;
    else if (region === 'mea') targetSet = meaCodes;

    return this.relayHubs.filter(h => targetSet.has(h.id.toUpperCase())).length;
  }

  zoomIn() {
    if (this.fabricMode === 'globe') {
      this.targetGlobeScale = Math.min(4.5, this.targetGlobeScale * 1.35);
      return;
    }
    if (this.d3WorldMapSvg && this.d3WorldMapZoom) {
      this.d3WorldMapSvg.transition().duration(350).call(this.d3WorldMapZoom.scaleBy as any, 1.5);
    }
  }

  zoomOut() {
    if (this.fabricMode === 'globe') {
      this.targetGlobeScale = Math.max(0.75, this.targetGlobeScale / 1.35);
      return;
    }
    if (this.d3WorldMapSvg && this.d3WorldMapZoom) {
      this.d3WorldMapSvg.transition().duration(350).call(this.d3WorldMapZoom.scaleBy as any, 0.67);
    }
  }

  resetZoom() {
    if (this.fabricMode === 'globe') {
      this.targetGlobeScale = 1.0;
      this.targetGlobeRot = this.homeRotation();
    } else if (this.d3WorldMapSvg && this.d3WorldMapZoom) {
      this.d3WorldMapSvg.transition().duration(500).call(this.d3WorldMapZoom.transform as any, d3.zoomIdentity);
    }
    this.activeRegionFilter = 'all';
    this.filterThreatIntelItems();
    this.cdr.detectChanges();
  }

  toggleMapExpanded() {
    this.isMapExpanded = !this.isMapExpanded;
    setTimeout(() => {
      if (this.fabricMode === 'map') this.initWorldMap();
      else if (this.fabricMode === 'globe') this.initGlobalGlobe();
    }, 250);
  }

  getRelayIps(hub: RelayHub | null): string[] {
    if (!hub) return [];
    const countryData = this.threatCountries.find(c =>
      c.country?.toLowerCase() === hub.name?.toLowerCase() ||
      c.country?.toLowerCase() === hub.city?.toLowerCase() ||
      c.code?.toLowerCase() === hub.id?.toLowerCase()
    );
    if (countryData && countryData.ips && countryData.ips.length > 0) {
      return countryData.ips;
    }
    return this.threatIntelItems
      .filter(i => i.country?.toLowerCase() === hub.name?.toLowerCase() || i.country?.toLowerCase() === hub.city?.toLowerCase())
      .map(i => i.ip);
  }

  selectCountryHub(hub: RelayHub) {
    this.selectedRelay = hub;
    this.threatSearchQuery = hub.name;
    this.filterThreatIntelItems();
    this.sideCardTab = 'threat';
    this.cdr.detectChanges();
  }

  clearSelectedRelay() {
    this.selectedRelay = null;
    this.threatSearchQuery = '';
    this.filterThreatIntelItems();
    this.cdr.detectChanges();
  }

  clearThreatSearch() {
    this.threatSearchQuery = '';
    this.filterThreatIntelItems();
    this.cdr.detectChanges();
  }

  filterByCountry(country: string) {
    this.threatSearchQuery = country;
    this.filterThreatIntelItems();
    this.sideCardTab = 'threat';
    this.cdr.detectChanges();
  }

  filterByIp(ip: string) {
    this.threatSearchQuery = ip;
    this.filterThreatIntelItems();
    this.sideCardTab = 'threat';
    this.cdr.detectChanges();
  }

  setSideCardTab(tab: 'threat' | 'orgs') {
    this.sideCardTab = tab;
    this.cdr.detectChanges();
  }

  focusThreatCountry(item: ThreatIntelTableItem) {
    const hub = this.relayHubs.find(h => h.city?.toLowerCase() === item.country?.toLowerCase() || h.name?.toLowerCase() === item.country?.toLowerCase());
    if (hub) {
      this.selectedRelay = hub;
    } else {
      this.selectedRelay = {
        id: item.code.toLowerCase(),
        name: item.country,
        city: item.country,
        region: `${item.code.toUpperCase()} Threat Attribution`,
        flag: item.flag,
        lat: item.lat,
        lon: item.lon,
        status: (item.hits >= 50 ? 'CRITICAL' : 'HIGH') as any,
        throughput: `${item.hits.toLocaleString()} listed`,
        latency: `${Math.round(10 + Math.abs(item.lat % 25))}ms`,
        loadPercent: 85,
        attackCount: item.hits,
      };
    }
    if (this.fabricMode === 'globe') {
      this.animateGlobeTo(item.lon, item.lat);
    } else if (this.fabricMode === 'map') {
      if (this.d3WorldMapSvg && this.d3WorldMapZoom && this.mapProjection) {
        const el = this.worldMapContainer?.nativeElement;
        const width = el?.clientWidth || 740;
        const height = el?.clientHeight || 460;
        const xy = this.mapProjection([item.lon, item.lat]);
        if (xy) {
          const scale = 3.5;
          const tX = width / 2 - xy[0] * scale;
          const tY = height / 2 - xy[1] * scale;
          const transform = d3.zoomIdentity.translate(tX, tY).scale(scale);
          this.d3WorldMapSvg.transition().duration(700).ease(d3.easeCubicOut)
            .call(this.d3WorldMapZoom.transform as any, transform);
        }
      }
    }
    this.cdr.detectChanges();
  }

  // Populate map nodes from real external IP traffic detections
  private updateRelayHubsFromRealData() {
    if (this.threatCountries && this.threatCountries.length > 0) {
      this.relayHubs = this.threatCountries.map((c: any) => {
        const hits = Number(c.hit_count || c.count || c.ip_count || 1);
        const threatLevel = hits >= 60 ? 'CRITICAL' : hits >= 20 ? 'HIGH' : 'ELEVATED';
        return {
          id: c.code?.toLowerCase() || c.country?.toLowerCase(),
          name: `${c.country}`,
          city: c.country,
          region: c.code ? `${c.code.toUpperCase()} Threat Attribution` : 'Global Threat Feed',
          flag: this.countryFlag(c.code),
          lat: Number(c.lat) || 0,
          lon: Number(c.lon) || 0,
          status: threatLevel as any,
          throughput: `${hits.toLocaleString()} listed`,
          latency: `${Math.round(10 + Math.abs(Number(c.lat) % 25))}ms`,
          loadPercent: Math.min(100, Math.round((hits / (this.threatCountries[0]?.hit_count || this.threatCountries[0]?.count || 1)) * 100)),
          attackCount: Number(c.ip_count) || 1,
        };
      });
    } else {
      this.relayHubs = [];
    }
  }

  private countryFlag(code: string): string {
    if (!code || code.length !== 2) return '🌐';
    return code.toUpperCase().replace(/./g, c =>
      String.fromCodePoint(127397 + c.charCodeAt(0))
    );
  }

  // ── 1. Interactive World Map (Real TopoJSON & Real Ingress Points) 

  private async loadWorldData() {
    try {
      this.cachedWorldData = await this.http.get('/assets/world-110m.json').toPromise();
      if (this.fabricMode === 'map') {
        this.initWorldMap();
      } else if (this.fabricMode === 'globe') {
        this.initGlobalGlobe();
      }
    } catch {}
  }

  private initWorldMap() {
    const container = d3.select('#security-fabric-map');
    if (container.empty()) return;
    if (!this.cachedWorldData || !this.cachedWorldData.objects) {
      // Return early if world topology json is still downloading; loadWorldData() will invoke initWorldMap() on arrival
      return;
    }
    container.selectAll('*').remove();

    const node = container.node() as HTMLElement;
    const width = node.clientWidth || 740;
    const height = node.clientHeight || 460;

    const svg = container.append('svg')
      .attr('width', '100%')
      .attr('height', '100%')
      .attr('viewBox', `0 0 ${width} ${height}`)
      .attr('preserveAspectRatio', 'xMidYMid meet')
      .style('cursor', 'grab');

    const defs = svg.append('defs');
    addGlowFilter(defs, 'map-glow-cyan', '#38bdf8', 5);
    addGlowFilter(defs, 'map-glow-emerald', '#34d399', 4);
    addGlowFilter(defs, 'map-glow-rose', '#f43f5e', 5);

    const projection = d3.geoNaturalEarth1()
      .scale(width / 5.2)
      .translate([width / 2.05, height / 1.75]);
    this.mapProjection = projection;

    const pathFn: any = d3.geoPath().projection(projection);

    // Viewport Group that supports smooth D3 Zoom & Pan
    const mapG = svg.append('g').attr('class', 'map-viewport');

    let currentK = 1;
    let renderNodesAndClusters: ((k: number) => void) | null = null;
    let clusterUpdateTimer: any = null;

    const zoom = d3.zoom<SVGSVGElement, unknown>()
      .scaleExtent([0.85, 8])
      .on('start', () => {
        svg.style('cursor', 'grabbing');
      })
      .on('zoom', (event: any) => {
        mapG.attr('transform', event.transform);
        currentK = event.transform.k;
        const k = currentK;
        mapG.selectAll('.ips-layer')
          .style('pointer-events', k >= 1.8 ? 'auto' : 'none');
        mapG.selectAll('.threat-ip-dot')
          .attr('r', 1.8 / k)
          .attr('opacity', k >= 1.8 ? 0.85 : 0.45);

        if (clusterUpdateTimer) clearTimeout(clusterUpdateTimer);
        clusterUpdateTimer = setTimeout(() => {
          if (renderNodesAndClusters) renderNodesAndClusters(k);
        }, 16);
      })
      .on('end', (event: any) => {
        svg.style('cursor', 'grab');
        if (renderNodesAndClusters) renderNodesAndClusters(event.transform.k);
      });

    svg.call(zoom as any);
    this.d3WorldMapZoom = zoom;
    this.d3WorldMapSvg = svg;

    // 1. Graticules
    const graticule = d3.geoGraticule10();
    mapG.append('path')
      .datum(graticule)
      .attr('d', pathFn as any)
      .attr('fill', 'none')
      .attr('stroke', 'rgba(56, 189, 248, 0.05)')
      .attr('stroke-width', 0.8);

    // 2. Base World Countries (Polygons)
    mapG.append('g').attr('class', 'land-masses')
      .selectAll('path')
      .data((topojson.feature(this.cachedWorldData, this.cachedWorldData.objects.countries) as any).features)
      .enter().append('path')
      .attr('class', 'country-boundary')
      .attr('d', pathFn as any)
      .attr('fill', '#0c1a2e')
      .attr('stroke', '#1e3a5f')
      .attr('stroke-width', 0.6)
      .style('cursor', 'grab')
      .on('mouseover', function() {
        d3.select(this)
          .attr('fill', '#11294a')
          .attr('stroke', '#38bdf8')
          .attr('stroke-width', 0.9);
      })
      .on('mouseout', function() {
        d3.select(this)
          .attr('fill', '#0c1a2e')
          .attr('stroke', '#1e3a5f')
          .attr('stroke-width', 0.6);
      });

    const prominentIds = new Set(['us', 'de', 'in', 'cn', 'br', 'au', 'ru', 'gb', 'jp', 'fr', 'ca', 'pk', 'sg', 'it', 'es']);
    const hubCoords = this.relayHubs.map(h => ({
      ...h,
      coords: projection([h.lon, h.lat]) as [number, number],
      isProminent: prominentIds.has(h.id.toLowerCase())
    })).filter(h => h.coords !== null && !isNaN(h.coords[0]) && !isNaN(h.coords[1]));

    // 3. Arcs from active countries to the signed-in person's place
    const targetCoords = this.home && projection(this.home);

    const linksGroup = mapG.append('g').attr('class', 'links-layer');
    if (targetCoords) hubCoords.forEach(hub => {
      const p1 = hub.coords;
      const p2 = targetCoords;
      const dx = p2[0] - p1[0];
      const dy = p2[1] - p1[1];
      const cx = (p1[0] + p2[0]) / 2 - dy * 0.15;
      const cy = (p1[1] + p2[1]) / 2 + dx * 0.15;

      linksGroup.append('path')
        .attr('d', `M${p1[0]},${p1[1]} Q${cx},${cy} ${p2[0]},${p2[1]}`)
        .attr('fill', 'none')
        .attr('stroke', 'rgba(56, 189, 248, 0.22)')
        .attr('stroke-width', 1.1)
        .attr('stroke-dasharray', '3, 4')
        .attr('class', 'relay-arc');
    });
    if (targetCoords) {
      const here = linksGroup.append('g').attr('class', 'home-pin').attr('transform', `translate(${targetCoords[0]}, ${targetCoords[1]})`);
      here.append('circle').attr('r', 7).attr('fill', 'none').attr('stroke', '#38bdf8').attr('stroke-width', 1.3);
      here.append('circle').attr('r', 3).attr('fill', '#38bdf8');
      here.append('title').text('Your location (approximate, by time zone)');
    }

    const tooltip = getOrCreateTooltip();

    // 4. Malicious Individual IP Pins Layer (All 200 IPs)
    const ipsGroup = mapG.append('g')
      .attr('class', 'ips-layer')
      .style('pointer-events', currentK >= 1.8 ? 'auto' : 'none');

    this.threatIntelItems.forEach(item => {
      const pt: [number, number] = [item.dispLon ?? item.lon, item.dispLat ?? item.lat];
      const coords = projection(pt);
      if (!coords || isNaN(coords[0]) || isNaN(coords[1])) return;

      const ipG = ipsGroup.append('g')
        .attr('class', 'threat-ip-pin')
        .attr('transform', `translate(${coords[0]}, ${coords[1]})`)
        .style('cursor', 'pointer')
        .on('click', (event: MouseEvent) => {
          event.stopPropagation();
          this.focusThreatCountry(item);
        })
        .on('mouseenter', (event: MouseEvent) => {
          event.stopPropagation();
          tooltip.style('opacity', 1);
          tooltip.html(`
            <div class="cyber-tt-head">
              <span class="cyber-tt-flag">${item.flag}</span>
              <strong class="text-rose-400 font-mono">${item.ip}</strong>
            </div>
            <div class="cyber-tt-body">
              <div class="tt-row"><span>Origin:</span> <b>${item.country} (${item.code})</b></div>
              <div class="tt-row"><span>Classification:</span> <b class="tt-danger">${item.threatType}</b></div>
              <div class="tt-row"><span>Source Feed:</span> <b>${item.feed}</b></div>
              <div class="tt-row"><span>Listed in ${item.country}:</span> <b class="tt-alert">${item.hits}</b></div>
              <div class="tt-row"><span>Coordinates:</span> <b>${item.lat.toFixed(2)}°, ${item.lon.toFixed(2)}°</b></div>
            </div>
          `);
          positionTooltip(event, tooltip, 260, 180);
        })
        .on('mousemove', (event: MouseEvent) => {
          event.stopPropagation();
          positionTooltip(event, tooltip, 260, 180);
        })
        .on('mouseleave', () => {
          tooltip.style('opacity', 0);
        });

      ipG.append('circle')
        .attr('class', 'threat-ip-dot')
        .attr('r', 1.8 / currentK)
        .attr('fill', '#fb7185')
        .attr('opacity', 0.55);
    });

    // 5. Google Maps-Style Dynamic Clustering Layer with Anti-Collision Labels
    const nodesGroup = mapG.append('g').attr('class', 'nodes-layer');

    renderNodesAndClusters = (k: number) => {
      nodesGroup.selectAll('*').remove();

      // Dynamic unpacking: At k >= 2.2 (continent zoom), threshold is 0 -> ALL countries unpack!
      const thresholdPx = k >= 2.2 ? 0 : Math.max(0, 32 - (k - 1) * 20);
      const assigned = new Set<string>();
      const clusters: any[] = [];
      const singles: any[] = [];

      // Sort hubs: prominent first so key cities anchor clusters cleanly
      const sortedHubs = [...hubCoords].sort((a, b) => {
        if (a.isProminent && !b.isProminent) return -1;
        if (!a.isProminent && b.isProminent) return 1;
        return (b.attackCount || 1) - (a.attackCount || 1);
      });

      for (let i = 0; i < sortedHubs.length; i++) {
        const hubA = sortedHubs[i];
        if (assigned.has(hubA.id)) continue;

        const group = [hubA];
        assigned.add(hubA.id);

        if (thresholdPx > 0) {
          for (let j = i + 1; j < sortedHubs.length; j++) {
            const hubB = sortedHubs[j];
            if (assigned.has(hubB.id)) continue;

            const screenDist = Math.hypot(
              (hubA.coords[0] - hubB.coords[0]) * k,
              (hubA.coords[1] - hubB.coords[1]) * k
            );

            if (screenDist < thresholdPx) {
              group.push(hubB);
              assigned.add(hubB.id);
            }
          }
        }

        if (group.length > 1) {
          const avgX = group.reduce((s, h) => s + h.coords[0], 0) / group.length;
          const avgY = group.reduce((s, h) => s + h.coords[1], 0) / group.length;
          clusters.push({
            id: `cl-${group[0].id}-${group.length}`,
            center: [avgX, avgY],
            hubs: group,
            count: group.length,
            totalIocs: group.reduce((s, h) => s + (h.attackCount || 1), 0)
          });
        } else {
          singles.push(hubA);
        }
      }

      // ── A. RENDER CLUSTER BADGES (Fixed constant screen size: 22px diameter) ─────
      clusters.forEach(cl => {
        const [cx, cy] = cl.center;
        const badgeRadius = 11 / k;
        const haloRadius = 16 / k;

        const clG = nodesGroup.append('g')
          .attr('class', 'cluster-badge-group')
          .attr('transform', `translate(${cx}, ${cy})`)
          .style('cursor', 'pointer')
          .on('click', (event: MouseEvent) => {
            event.stopPropagation();
            // Google Maps smooth zoom-to-unpack behavior
            const targetK = Math.min(8, Math.max(k * 2.2, 2.5));
            const tX = width / 2 - cx * targetK;
            const tY = height / 2 - cy * targetK;
            svg.transition().duration(600).ease(d3.easeCubicOut)
              .call(zoom.transform as any, d3.zoomIdentity.translate(tX, tY).scale(targetK));
          })
          .on('mouseenter', (event: MouseEvent) => {
            event.stopPropagation();
            clG.select('.cluster-badge-core')
              .attr('fill', '#e11d48')
              .attr('stroke', '#ffffff');
            tooltip.style('opacity', 1);
            tooltip.html(`
              <div class="cyber-tt-head">
                <span class="text-rose-400 font-mono font-bold">📍 Threat Cluster (${cl.count} Countries)</span>
              </div>
              <div class="cyber-tt-body">
                <div class="tt-row"><span>Listed IPs:</span> <b class="text-rose-400">${cl.totalIocs.toLocaleString()}</b></div>
                <div class="tt-row"><span>Locations:</span> <b>${cl.hubs.map((h: any) => h.flag + ' ' + h.name).slice(0, 6).join(', ')}${cl.hubs.length > 6 ? ` +${cl.hubs.length - 6} more` : ''}</b></div>
                <div style="margin-top: 6px; font-size: 10px; color: #fb7185; border-top: 1px solid rgba(255,255,255,0.08); padding-top: 4px;">
                  ⚡ Click badge to zoom in & unpack individual countries
                </div>
              </div>
            `);
            positionTooltip(event, tooltip, 280, 190);
          })
          .on('mousemove', (event: MouseEvent) => {
            event.stopPropagation();
            positionTooltip(event, tooltip, 280, 190);
          })
          .on('mouseleave', () => {
            clG.select('.cluster-badge-core')
              .attr('fill', '#260914')
              .attr('stroke', '#f43f5e');
            tooltip.style('opacity', 0);
          });

        // 1. Dedicated Solid Hit Target - perfectly captures all pointer events
        clG.append('circle')
          .attr('class', 'cluster-hit-target')
          .attr('r', 16 / k)
          .attr('fill', '#000000')
          .attr('opacity', 0.001)
          .style('pointer-events', 'all');

        // 2. Pulsing glowing outer aura (Red / Rose)
        clG.append('circle')
          .attr('class', 'cluster-halo-pulse')
          .attr('r', haloRadius)
          .attr('fill', 'rgba(244, 63, 94, 0.16)')
          .attr('stroke', '#f43f5e')
          .attr('stroke-width', 1.2 / k)
          .attr('stroke-dasharray', `${2.5 / k}, ${2 / k}`)
          .attr('filter', 'url(#map-glow-rose)')
          .style('pointer-events', 'none');

        // 3. Inner solid cyber circle (Deep Crimson & Red border)
        clG.append('circle')
          .attr('class', 'cluster-badge-core')
          .attr('r', badgeRadius)
          .attr('fill', '#260914')
          .attr('stroke', '#f43f5e')
          .attr('stroke-width', 1.6 / k)
          .style('pointer-events', 'none');

        // 4. Cluster count text
        clG.append('text')
          .attr('class', 'cluster-badge-text')
          .attr('font-size', `${9.5 / k}px`)
          .attr('fill', '#ffffff')
          .style('pointer-events', 'none')
          .text(cl.count);
      });

      // ── B. RENDER INDIVIDUAL HUBS WITH COLLISION AVOIDANCE ─────
      const placedLabelBoxes: { x1: number; y1: number; x2: number; y2: number }[] = [];

      singles.forEach(hub => {
        const [cx, cy] = hub.coords;
        const isProminent = hub.isProminent;

        const g = nodesGroup.append('g')
          .datum({ hub, isProminent })
          .attr('transform', `translate(${cx}, ${cy})`)
          .style('cursor', 'pointer');

        // Label collision detection in screen space to guarantee zero overlapping text
        const labelText = hub.city || hub.name;
        const charWidth = 6.0;
        const labelW = labelText.length * charWidth + 8;
        const labelH = 12;
        const screenX = cx * k;
        const screenY = cy * k + 12;
        const box = {
          x1: screenX - labelW / 2,
          x2: screenX + labelW / 2,
          y1: screenY - 2,
          y2: screenY + labelH + 2
        };

        let collides = clusters.some(cl => {
          const clScreenX = cl.center[0] * k;
          const clScreenY = cl.center[1] * k;
          return Math.hypot(clScreenX - screenX, clScreenY - screenY) < 24;
        });

        if (!collides) {
          collides = placedLabelBoxes.some(p =>
            !(box.x2 < p.x1 || box.x1 > p.x2 || box.y2 < p.y1 || box.y1 > p.y2)
          );
        }

        const canShowLabel = !collides;
        if (canShowLabel) {
          placedLabelBoxes.push(box);
        }

        // Unified mouse handlers on parent group
        g.on('click', (event: MouseEvent) => {
            event.stopPropagation();
            this.selectCountryHub(hub);
          })
          .on('mouseenter', (event: MouseEvent) => {
            event.stopPropagation();
            g.select('.country-label')
              .style('opacity', '1')
              .attr('fill', '#38bdf8');
            g.select('.ping-halo')
              .attr('stroke', '#38bdf8')
              .attr('stroke-width', 1.8 / k);

            tooltip.style('opacity', 1);
            tooltip.html(`
              <div class="cyber-tt-head">
                <span class="cyber-tt-flag">${hub.flag}</span>
                <strong>${hub.name}</strong>
              </div>
              <div class="cyber-tt-body">
                <div class="tt-row"><span>Attribution:</span> <b>${hub.region}</b></div>
                <div class="tt-row"><span>Threat Level:</span> <b class="text-rose-400 font-bold">${hub.status}</b></div>
                <div class="tt-row"><span>Listed IPs:</span> <b class="text-amber-400 font-mono">${(hub.attackCount || 1).toLocaleString()}</b></div>
                <div class="tt-row"><span>Coordinates:</span> <b>${hub.lat}°, ${hub.lon}°</b></div>
              </div>
            `);
            positionTooltip(event, tooltip, 260, 180);
          })
          .on('mousemove', (event: MouseEvent) => {
            event.stopPropagation();
            positionTooltip(event, tooltip, 260, 180);
          })
          .on('mouseleave', () => {
            g.select('.country-label')
              .style('opacity', canShowLabel ? '0.9' : '0')
              .attr('fill', '#cbd5e1');
            g.select('.ping-halo')
              .attr('stroke', '#f43f5e')
              .attr('stroke-width', 1 / k);
            tooltip.style('opacity', 0);
          });

        // 1. Dedicated Solid Hit Target for single country pin
        g.append('circle')
          .attr('r', 12 / k)
          .attr('fill', '#000000')
          .attr('opacity', 0.001)
          .style('pointer-events', 'all');

        // 2. Pulsing halo (purely visual)
        g.append('circle')
          .attr('class', 'ping-halo')
          .attr('r', 8.5 / k)
          .attr('fill', 'rgba(244, 63, 94, 0.12)')
          .attr('stroke', '#f43f5e')
          .attr('stroke-width', 1 / k)
          .attr('filter', 'url(#map-glow-rose)')
          .style('pointer-events', 'none');

        // 3. Hub core dot (purely visual)
        g.append('circle')
          .attr('class', 'hub-core-dot')
          .attr('r', 3.5 / k)
          .attr('fill', '#f43f5e')
          .attr('stroke', '#ffffff')
          .attr('stroke-width', 1 / k)
          .style('pointer-events', 'none');

        // 4. Country label text (purely visual)
        g.append('text')
          .attr('class', 'country-label')
          .attr('x', 0)
          .attr('y', 12 / k)
          .attr('text-anchor', 'middle')
          .attr('fill', '#cbd5e1')
          .attr('font-size', `${9.5 / k}px`)
          .attr('font-weight', '600')
          .attr('letter-spacing', '0.03em')
          .style('opacity', canShowLabel ? 0.9 : 0)
          .style('pointer-events', 'none')
          .text(labelText);
      });
    };

    // Initial render of Google Maps clusters at k = 1
    renderNodesAndClusters(currentK);
  }

  // ── 5. 3D Rotating Earth Globe with All Countries & Malicious IPs ──
  private initGlobalGlobe() {
    const el = this.globalGlobe?.nativeElement;
    if (!el) return;

    this.destroyGlobalGlobe();
    d3.select(el).selectAll('*').remove();
    el.style.position = 'relative';

    const W = el.clientWidth || 740;
    const H = el.clientHeight || 340;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);

    const canvas = d3.select(el).append('canvas')
      .node() as HTMLCanvasElement;
    canvas.width = Math.round(W * dpr);
    canvas.height = Math.round(H * dpr);
    canvas.style.width = `${W}px`;
    canvas.style.height = `${H}px`;
    canvas.style.position = 'absolute';
    canvas.style.top = '0';
    canvas.style.left = '0';
    canvas.style.cursor = 'grab';

    const ctx = canvas.getContext('2d', { alpha: true })!;
    ctx.scale(dpr, dpr);

    const baseR = Math.min(W, H) * 0.44;
    const rot = this.homeRotation();
    const proj = d3.geoOrthographic()
      .scale(baseR * this.globeScale)
      .translate([W / 2, H / 2])
      .clipAngle(90)
      .rotate(rot);

    const pCtx = d3.geoPath().projection(proj).context(ctx);

    let land: any = null;
    let borders: any = null;
    if (this.cachedWorldData) {
      try {
        land = (topojson as any).feature(this.cachedWorldData, this.cachedWorldData.objects.countries);
        borders = (topojson as any).mesh(this.cachedWorldData, this.cachedWorldData.objects.countries, (a: any, b: any) => a !== b);
      } catch (err) {}
    }
    const grat = d3.geoGraticule().step([20, 20])();

    const frontHemi = (lonLat: [number, number]) =>
      d3.geoDistance(lonLat, [-rot[0], -rot[1]] as [number, number]) < Math.PI / 2;

    const home = this.home;

    // Plot ALL threat hubs & ALL individual malicious IPs
    const allHubs = this.relayHubs;
    const allIps = this.threatIntelItems;

    // Flying animated particles along arcs
    const particles = allHubs.slice(0, 28).flatMap(hub =>
      [0, 0.5].map(offset => ({
        src: [hub.lon, hub.lat] as [number, number],
        t: (offset + Math.random() * 0.2) % 1,
        speed: 0.0035 + Math.random() * 0.002,
      }))
    );

    // Interactive Tooltip & State
    const tooltip = getOrCreateTooltip();
    let isHovered = false;
    let isUserDragging = false;
    let hoveredNode: { type: 'ip' | 'hub'; data: any; xy: [number, number] } | null = null;

    // Mouse Wheel Zoom Listener on 3D Globe Canvas
    canvas.addEventListener('wheel', (e: WheelEvent) => {
      e.preventDefault();
      const zoomFactor = e.deltaY < 0 ? 1.15 : 0.87;
      this.targetGlobeScale = Math.max(0.75, Math.min(4.5, this.targetGlobeScale * zoomFactor));
    }, { passive: false });

    canvas.addEventListener('mousemove', (e: MouseEvent) => {
      const rect = canvas.getBoundingClientRect();
      const mx = e.clientX - rect.left;
      const my = e.clientY - rect.top;

      let foundIp: ThreatIntelTableItem | null = null;
      let foundHub: RelayHub | null = null;
      let foundXy: [number, number] | null = null;
      let minDistance = 14;

      // 1. Check individual IPs first
      for (const item of allIps) {
        const pt: [number, number] = [item.dispLon ?? item.lon, item.dispLat ?? item.lat];
        if (!frontHemi(pt)) continue;
        const xy = proj(pt);
        if (!xy) continue;
        const dist = Math.hypot(mx - xy[0], my - xy[1]);
        if (dist < minDistance) {
          minDistance = dist;
          foundIp = item;
          foundXy = xy;
        }
      }

      // 2. Check country hubs if not closely over an IP
      if (!foundIp) {
        let minHubDist = 18;
        for (const hub of allHubs) {
          if (!frontHemi([hub.lon, hub.lat])) continue;
          const xy = proj([hub.lon, hub.lat]);
          if (!xy) continue;
          const dist = Math.hypot(mx - xy[0], my - xy[1]);
          if (dist < minHubDist) {
            minHubDist = dist;
            foundHub = hub;
            foundXy = xy;
          }
        }
      }

      if (foundIp && foundXy) {
        isHovered = true;
        canvas.style.cursor = 'pointer';
        hoveredNode = { type: 'ip', data: foundIp, xy: foundXy };
        tooltip.style('opacity', '1');
        tooltip.html(`
          <div class="cyber-tt-head">
            <span class="cyber-tt-flag">${foundIp.flag}</span>
            <strong class="text-rose-400 font-mono">${foundIp.ip}</strong>
          </div>
          <div class="cyber-tt-body">
            <div class="tt-row"><span>Origin:</span> <b>${foundIp.country} (${foundIp.code})</b></div>
            <div class="tt-row"><span>Classification:</span> <b class="tt-danger">${foundIp.threatType}</b></div>
            <div class="tt-row"><span>Feed Source:</span> <b>${foundIp.feed}</b></div>
            <div class="tt-row"><span>Listed in ${foundIp.country}:</span> <b class="tt-alert">${foundIp.hits}</b></div>
            <div class="tt-row"><span>Coordinates:</span> <b>${foundIp.lat.toFixed(2)}°, ${foundIp.lon.toFixed(2)}°</b></div>
          </div>
        `);
        const tx = Math.min(window.innerWidth - 270, Math.max(10, e.clientX + 16));
        const ty = Math.min(window.innerHeight - 170, Math.max(10, e.clientY - 24));
        tooltip.style('left', `${tx}px`).style('top', `${ty}px`);
      } else if (foundHub && foundXy) {
        isHovered = true;
        canvas.style.cursor = 'pointer';
        hoveredNode = { type: 'hub', data: foundHub, xy: foundXy };
        tooltip.style('opacity', '1');
        tooltip.html(`
          <div class="cyber-tt-head">
            <span class="cyber-tt-flag">${foundHub.flag}</span>
            <strong>${foundHub.name}</strong>
          </div>
          <div class="cyber-tt-body">
            <div class="tt-row"><span>Attribution:</span> <b>${foundHub.region}</b></div>
            <div class="tt-row"><span>Status:</span> <b class="tt-status">${foundHub.status}</b></div>
            <div class="tt-row"><span>Listed IPs:</span> <b class="text-rose-400">${(foundHub.attackCount || 1).toLocaleString()}</b></div>
            <div class="tt-row"><span>Coordinates:</span> <b>${foundHub.lat}°, ${foundHub.lon}°</b></div>
          </div>
        `);
        const tx = Math.min(window.innerWidth - 270, Math.max(10, e.clientX + 16));
        const ty = Math.min(window.innerHeight - 170, Math.max(10, e.clientY - 24));
        tooltip.style('left', `${tx}px`).style('top', `${ty}px`);
      } else {
        isHovered = false;
        hoveredNode = null;
        canvas.style.cursor = isUserDragging ? 'grabbing' : 'grab';
        tooltip.style('opacity', '0');
      }
    });

    canvas.addEventListener('click', () => {
      if (hoveredNode) {
        if (hoveredNode.type === 'ip') {
          this.focusThreatCountry(hoveredNode.data);
        } else {
          this.selectCountryHub(hoveredNode.data);
        }
      }
    });

    canvas.addEventListener('mouseleave', () => {
      isHovered = false;
      hoveredNode = null;
      tooltip.style('opacity', '0');
    });

    // Drag-to-Rotate Interaction with zoom-aware sensitivity
    let dragStart: [number, number] | null = null;
    let rotStart: [number, number, number] = [...rot] as [number, number, number];

    d3.select(canvas).call(
      (d3.drag() as any)
        .on('start', (event: any) => {
          isUserDragging = true;
          this.targetGlobeRot = null;
          dragStart = [event.x, event.y];
          rotStart = [...rot] as [number, number, number];
          canvas.style.cursor = 'grabbing';
        })
        .on('drag', (event: any) => {
          if (!dragStart) return;
          const sens = 0.35 / Math.max(1, this.globeScale * 0.65);
          rot[0] = rotStart[0] + (event.x - dragStart[0]) * sens;
          rot[1] = Math.max(-75, Math.min(75, rotStart[1] - (event.y - dragStart[1]) * sens));
          proj.rotate(rot);
        })
        .on('end', () => {
          dragStart = null;
          isUserDragging = false;
          canvas.style.cursor = 'grab';
        })
    );

    // Continuous Animation Frame (Pure Canvas 60 FPS)
    let animTime = 0;
    const frame = () => {
      animTime += 0.03;

      // 1. Camera Rotation
      if (this.targetGlobeRot) {
        const dRot0 = ((this.targetGlobeRot[0] - rot[0] + 540) % 360) - 180;
        const dRot1 = this.targetGlobeRot[1] - rot[1];
        rot[0] += dRot0 * 0.08;
        rot[1] += dRot1 * 0.08;
        proj.rotate(rot);
        if (Math.abs(dRot0) < 0.3 && Math.abs(dRot1) < 0.3) {
          this.targetGlobeRot = null;
        }
      } else if (!isUserDragging && !isHovered) {
        rot[0] += 0.12; // buttery smooth cinematic rotation
        proj.rotate(rot);
      }

      // 2. Smooth Lerp Scale
      this.globeScale += (this.targetGlobeScale - this.globeScale) * 0.12;
      const currentR = baseR * this.globeScale;
      proj.scale(currentR);

      ctx.clearRect(0, 0, W, H);

      // 3. Dynamic Atmosphere glow behind sphere
      const atmoGrad = ctx.createRadialGradient(W / 2, H / 2, currentR * 0.88, W / 2, H / 2, currentR * 1.25);
      atmoGrad.addColorStop(0, 'rgba(56, 189, 248, 0.22)');
      atmoGrad.addColorStop(0.5, 'rgba(56, 189, 248, 0.06)');
      atmoGrad.addColorStop(1, 'rgba(56, 189, 248, 0)');

      ctx.beginPath();
      ctx.arc(W / 2, H / 2, currentR * 1.22, 0, Math.PI * 2);
      ctx.fillStyle = atmoGrad;
      ctx.fill();

      // 4. Earth ocean sphere
      const oceanGrad = ctx.createRadialGradient(W / 2, H / 2, 0, W / 2, H / 2, currentR * 1.05);
      oceanGrad.addColorStop(0, '#09152b');
      oceanGrad.addColorStop(0.7, '#060f20');
      oceanGrad.addColorStop(1, '#030814');

      ctx.beginPath();
      pCtx({ type: 'Sphere' } as any);
      ctx.fillStyle = oceanGrad;
      ctx.fill();

      // 5. Graticule lines
      ctx.beginPath();
      pCtx(grat);
      ctx.strokeStyle = 'rgba(56, 189, 248, 0.07)';
      ctx.lineWidth = 0.5;
      ctx.stroke();

      // 6. Continents & Landmasses
      if (land) {
        ctx.beginPath();
        pCtx(land as any);
        ctx.fillStyle = '#0e223e';
        ctx.fill();
        ctx.strokeStyle = 'rgba(56, 189, 248, 0.36)';
        ctx.lineWidth = 0.7;
        ctx.stroke();
      }

      // 7. Country borders
      if (borders) {
        ctx.beginPath();
        pCtx(borders as any);
        ctx.strokeStyle = 'rgba(56, 189, 248, 0.16)';
        ctx.lineWidth = 0.4;
        ctx.stroke();
      }

      // 8. Earth outer rim glow
      ctx.beginPath();
      pCtx({ type: 'Sphere' } as any);
      ctx.strokeStyle = 'rgba(56, 189, 248, 0.55)';
      ctx.lineWidth = 1.6;
      ctx.stroke();

      // 9. Great Circle Threat Ingress Arcs
      if (home) allHubs.slice(0, 24).forEach(hub => {
        const interp = d3.geoInterpolate([hub.lon, hub.lat], home);
        ctx.beginPath();
        let first = true;
        for (let s = 0; s <= 20; s++) {
          const pt = interp(s / 20) as [number, number];
          if (frontHemi(pt)) {
            const xy = proj(pt);
            if (xy) {
              if (first) { ctx.moveTo(xy[0], xy[1]); first = false; }
              else { ctx.lineTo(xy[0], xy[1]); }
            }
          } else {
            first = true;
          }
        }
        ctx.strokeStyle = 'rgba(56, 189, 248, 0.26)';
        ctx.lineWidth = 1.0;
        ctx.setLineDash([3, 4]);
        ctx.stroke();
        ctx.setLineDash([]);
      });

      // 10. Animated Flying Particles along Arcs
      if (home) particles.forEach(p => {
        p.t = (p.t + p.speed) % 1;
        const interp = d3.geoInterpolate(p.src, home);
        const pt = interp(p.t) as [number, number];
        if (frontHemi(pt)) {
          const xy = proj(pt);
          if (xy) {
            ctx.beginPath();
            ctx.arc(xy[0], xy[1], 2, 0, Math.PI * 2);
            ctx.fillStyle = '#38bdf8';
            ctx.shadowColor = '#38bdf8';
            ctx.shadowBlur = 6;
            ctx.fill();
            ctx.shadowBlur = 0;
          }
        }
      });

      // 11. All Individual Malicious IPs (All 200 IPs)
      allIps.forEach(item => {
        const pt: [number, number] = [item.dispLon ?? item.lon, item.dispLat ?? item.lat];
        if (frontHemi(pt)) {
          const xy = proj(pt);
          if (xy) {
            ctx.beginPath();
            ctx.arc(xy[0], xy[1], 2.2, 0, Math.PI * 2);
            ctx.fillStyle = '#fb7185';
            ctx.fill();
          }
        }
      });

      // 12. All Country Threat Hub Beacons with Dynamic Text when Zoomed In
      allHubs.forEach(hub => {
        const coords: [number, number] = [hub.lon, hub.lat];
        if (frontHemi(coords)) {
          const xy = proj(coords);
          if (xy) {
            const pulse = (Math.sin(animTime * 3 + hub.lat) + 1) / 2;

            ctx.beginPath();
            ctx.arc(xy[0], xy[1], 5 + pulse * 4, 0, Math.PI * 2);
            ctx.strokeStyle = `rgba(244, 63, 94, ${0.35 + pulse * 0.45})`;
            ctx.lineWidth = 1.1;
            ctx.stroke();

            ctx.beginPath();
            ctx.arc(xy[0], xy[1], 3.2, 0, Math.PI * 2);
            ctx.fillStyle = '#f43f5e';
            ctx.fill();

            ctx.beginPath();
            ctx.arc(xy[0], xy[1], 1.2, 0, Math.PI * 2);
            ctx.fillStyle = '#ffffff';
            ctx.fill();

            // When zoomed in on the 3D globe (scale >= 1.7), render clean country label on canvas
            if (this.globeScale >= 1.7) {
              ctx.font = '600 10px monospace, sans-serif';
              ctx.fillStyle = '#e2e8f0';
              ctx.textAlign = 'center';
              ctx.fillText(hub.city || hub.name, xy[0], xy[1] + 13);
            }
          }
        }
      });

      // 13. The signed-in person's place (cyan)
      if (home && frontHemi(home)) {
        const xy = proj(home);
        if (xy) {
          const pulse = (Math.sin(animTime * 4) + 1) / 2;
          ctx.beginPath();
          ctx.arc(xy[0], xy[1], 7 + pulse * 5, 0, Math.PI * 2);
          ctx.strokeStyle = `rgba(56, 189, 248, ${0.4 + pulse * 0.5})`;
          ctx.lineWidth = 1.3;
          ctx.stroke();

          ctx.beginPath();
          ctx.arc(xy[0], xy[1], 3.5, 0, Math.PI * 2);
          ctx.fillStyle = '#38bdf8';
          ctx.fill();
        }
      }

      // 14. Highlight Ring on Hovered Node
      if (hoveredNode) {
        const pt: [number, number] = hoveredNode.type === 'ip'
          ? [hoveredNode.data.dispLon ?? hoveredNode.data.lon, hoveredNode.data.dispLat ?? hoveredNode.data.lat]
          : [hoveredNode.data.lon, hoveredNode.data.lat];
        if (frontHemi(pt)) {
          const xy = proj(pt);
          if (xy) {
            ctx.beginPath();
            ctx.arc(xy[0], xy[1], 10, 0, Math.PI * 2);
            ctx.strokeStyle = '#f43f5e';
            ctx.lineWidth = 1.8;
            ctx.shadowColor = '#f43f5e';
            ctx.shadowBlur = 10;
            ctx.stroke();
            ctx.shadowBlur = 0;
          }
        }
      }

      this.globeAnimationFrame = requestAnimationFrame(frame);
    };

    // Pure canvas redraw loop — keep it out of Angular's zone so 60fps
    // rendering doesn't trigger a full-app change-detection pass every frame.
    this.zone.runOutsideAngular(() => {
      this.globeAnimationFrame = requestAnimationFrame(frame);
    });
  }

  private destroyGlobalGlobe() {
    if (this.globeAnimationFrame !== null) {
      cancelAnimationFrame(this.globeAnimationFrame);
      this.globeAnimationFrame = null;
    }
    const host = this.globalGlobe?.nativeElement;
    if (host) {
      d3.select(host).selectAll('*').remove();
    }
  }
}
