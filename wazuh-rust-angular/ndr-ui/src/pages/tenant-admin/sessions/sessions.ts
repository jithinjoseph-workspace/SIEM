import {
  Component, Input, OnInit, OnDestroy, AfterViewInit, ElementRef, ViewChild,
  ChangeDetectionStrategy, signal, computed, ViewEncapsulation, inject, NgZone
} from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { HttpClient } from '@angular/common/http';
import {
  LucideAngularModule,
  Activity, RefreshCw, XCircle, AlertCircle, Server, Search,
  Check, User, Laptop, Terminal, MapPin,
  ZoomIn, ZoomOut, RotateCcw, Globe, Shield, Radio, Sparkles
} from 'lucide-angular';
import * as d3 from 'd3';
import * as topojson from 'topojson-client';
import { Api } from '../../../services/api/api';
import { AuthService } from '../../../services/auth/auth';

export interface SessionPin {
  username: string;
  ip: string;
  device: string;
  city: string;
  country: string;
  lat: number;
  lon: number;
  loginTime: string;
  role: string;
}

@Component({
  selector: 'app-sessions',
  standalone: true,
  changeDetection: ChangeDetectionStrategy.OnPush,
  encapsulation: ViewEncapsulation.None,
  imports: [CommonModule, FormsModule, LucideAngularModule],
  templateUrl: './sessions.html',
  styleUrl: './sessions.css',
})
export class Sessions implements OnInit, OnDestroy, AfterViewInit {
  @Input() tenantId = '';

  private api = inject(Api);
  private auth = inject(AuthService);
  private http = inject(HttpClient);
  private ngZone = inject(NgZone);

  @ViewChild('globeCanvasRef', { static: false }) globeCanvasRef!: ElementRef<HTMLCanvasElement>;
  @ViewChild('globeContainerRef', { static: false }) globeContainerRef!: ElementRef<HTMLDivElement>;

  // Lucide Icons
  readonly ActivityIcon = Activity;
  readonly RefreshCwIcon = RefreshCw;
  readonly XCircleIcon = XCircle;
  readonly AlertCircleIcon = AlertCircle;
  readonly ServerIcon = Server;
  readonly SearchIcon = Search;
  readonly CheckIcon = Check;
  readonly UserIcon = User;
  readonly LaptopIcon = Laptop;
  readonly TerminalIcon = Terminal;
  readonly MapPinIcon = MapPin;
  readonly ZoomInIcon = ZoomIn;
  readonly ZoomOutIcon = ZoomOut;
  readonly RotateCcwIcon = RotateCcw;
  readonly GlobeIcon = Globe;
  readonly ShieldIcon = Shield;
  readonly RadioIcon = Radio;
  readonly SparklesIcon = Sparkles;

  // Search — filters the session list below by username, device, or IP.
  readonly searchQuery = signal('');

  // Active Sessions State
  readonly activeSessions = signal<any[]>([]);
  readonly sessionsLoading = signal(false);
  readonly sessionsGrouped = signal<Record<string, any[]>>({});
  readonly sessionPins = signal<SessionPin[]>([]);
  readonly hoveredPin = signal<SessionPin | null>(null);
  // Other sessions sharing the exact same IP as hoveredPin — they land on the
  // identical lat/lon and would otherwise render as one dot with only the
  // first session's info reachable by hover, silently hiding the rest.
  readonly hoveredGroup = signal<SessionPin[]>([]);
  readonly selectedPin = signal<SessionPin | null>(null);

  // Session Termination State
  readonly forceLogoutConfirmUser = signal('');
  /** The session (jti) whose sign-out waits for confirmation. */
  readonly forceLogoutSession = signal('');
  readonly message = signal('');
  readonly messageType = signal<'success' | 'error'>('success');
  readonly showSessionsDrawer = signal(true);
  readonly loadError = signal('');

  // Where the client's own network is: sessions from local addresses are placed there
  readonly site = signal<{ name: string; lat: number; lon: number } | null>(null);
  // The place of this browser's time zone: the stand-in until an admin sets the site
  private readonly zonePlace = signal<{ lat: number; lon: number; code: string; name: string } | null>(null);
  readonly placingSite = signal(false);
  readonly siteDraft = signal<{ lat: number; lon: number } | null>(null);
  readonly siteName = signal('');
  readonly siteSaving = signal(false);

  // Continent presets for quick focus
  readonly continents = [
    { id: 'world', name: 'World', rot: [0, -18, 0] as [number, number, number] },
    { id: 'na', name: 'N. America', rot: [100, -38, 0] as [number, number, number] },
    { id: 'sa', name: 'S. America', rot: [60, 20, 0] as [number, number, number] },
    { id: 'eu', name: 'Europe', rot: [-15, -50, 0] as [number, number, number] },
    { id: 'africa', name: 'Africa', rot: [-20, 5, 0] as [number, number, number] },
    { id: 'asia', name: 'Asia', rot: [-95, -28, 0] as [number, number, number] },
    { id: 'oceania', name: 'Oceania', rot: [-135, 25, 0] as [number, number, number] },
  ];
  selectedContinent = 'world';

  // 3D Orthographic Earth Globe State
  private globeRot: [number, number, number] = [0, -18, 0];
  private targetGlobeRot: [number, number, number] | null = null;
  private globeScale = 1.0;
  private targetGlobeScale = 1.0;
  isAutoRotating = true;
  private isDragging = false;
  private dragStart: { x: number; y: number } | null = null;
  private rotStart: [number, number, number] = [0, -18, 0];
  tooltipPos = { x: 0, y: 0 };

  private readonly stillMotion = !!window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
  private rafId: number | null = null;
  private resizeObserver: ResizeObserver | null = null;

  // Cartographic features from TopoJSON
  private cachedWorldData: any = null;
  private landFeature: any = null;
  private countryBorders: any = null;
  private graticule = d3.geoGraticule().step([18, 18])();

  ngOnInit() {
    if (!this.tenantId) {
      this.tenantId = this.auth.getUser()?.tenant_id || 'default';
    }
    this.loadWorldData();
    this.loadTimeZonePlace();
    this.loadActiveSessions();
  }

  ngAfterViewInit() {
    this.setupInteractionListeners();
    this.setupResizeObserver();
    this.ngZone.runOutsideAngular(() => {
      this.animateGlobe();
    });
  }

  ngOnDestroy() {
    if (this.rafId) {
      cancelAnimationFrame(this.rafId);
    }
    if (this.resizeObserver) {
      this.resizeObserver.disconnect();
    }
  }

  // ── TopoJSON World Map Loading ──
  private loadWorldData() {
    this.http.get('/assets/world-110m.json').subscribe({
      next: (data: any) => {
        this.cachedWorldData = data;
        try {
          this.countryBorders = (topojson as any).mesh(data, data.objects.countries, (a: any, b: any) => a !== b);
          if (data.objects.land) {
            this.landFeature = (topojson as any).feature(data, data.objects.land);
          } else if (data.objects.countries) {
            this.landFeature = (topojson as any).feature(data, data.objects.countries);
          }
        } catch (e) {
          console.error('Error parsing world data:', e);
        }
      },
      error: (err) => {
        console.warn('Could not load /assets/world-110m.json', err);
      }
    });
  }

  // ── Session Loading ──
  loadActiveSessions() {
    this.sessionsLoading.set(true);
    this.api.getActiveSessions().subscribe({
      next: (data: any) => {
        const sessions: any[] = data.sessions || [];

        const grouped: Record<string, any[]> = {};
        for (const s of sessions) {
          if (!grouped[s.username]) grouped[s.username] = [];
          grouped[s.username].push(s);
        }
        this.activeSessions.set(sessions);
        this.sessionsGrouped.set(grouped);
        this.sessionsLoading.set(false);

        this.loadError.set('');
        this.site.set(data.site || null);
        this.placeSessions(sessions);
      },
      error: (e) => {
        this.sessionsLoading.set(false);
        this.loadError.set(e?.error?.message || 'The sessions could not be loaded.');
      }
    });
  }

  // assets/timezones.json: time zone -> [lat, lon, country], made from the public tz database
  private loadTimeZonePlace() {
    this.http.get<Record<string, [number, number, string]>>('/assets/timezones.json').subscribe({
      next: zones => {
        const z = zones[Intl.DateTimeFormat().resolvedOptions().timeZone];
        if (!z) return;
        const country = new Intl.DisplayNames(['en'], { type: 'region' }).of(z[2]) || z[2];
        this.zonePlace.set({ lat: z[0], lon: z[1], code: z[2], name: `${country} (approximate, by time zone)` });
        this.placeSessions(this.activeSessions());
      },
      error: err => console.warn('Could not load /assets/timezones.json', err),
    });
  }

  private isLocal(s: any): boolean {
    return s.ip_kind === 'private' || s.ip_kind === 'server';
  }

  // Public addresses are placed by the server's own GeoLite2 file. Local ones are at the site an
  // admin set, else where this browser is, but only when it is on the local network itself.
  private placeSessions(sessions: any[]) {
    const site = this.site();
    const zone = sessions.some(s => s.current && this.isLocal(s)) ? this.zonePlace() : null;
    const home = site ? { city: site.name, lat: site.lat, lon: site.lon }
      : zone && { city: zone.name, country_code: zone.code, lat: zone.lat, lon: zone.lon };
    const first = !this.sessionPins().length;
    this.sessionPins.set(sessions
      .map(s => home && this.isLocal(s) ? { ...s, location: home } : s)
      .filter(s => typeof s.location?.lat === 'number' && typeof s.location?.lon === 'number')
      .map((s): SessionPin => ({
        username: s.username,
        ip: s.ip,
        device: this.deviceName(s),
        city: s.location.city || s.location.country || 'Unknown',
        country: s.location.country_code || '',
        lat: s.location.lat,
        lon: s.location.lon,
        loginTime: this.formatTime(s.login_time),
        role: s.role || 'User',
      })));
    if (first) this.turnToPins();
  }

  private turnToPins() {
    const p = this.sessionPins()[0];
    if (p) this.targetGlobeRot = [-p.lon, -p.lat, 0];
  }

  private samePlace(a: SessionPin, b: SessionPin): boolean {
    return a.lat === b.lat && a.lon === b.lon;
  }

  // One dot per place, with how many sessions are there
  readonly places = computed(() => {
    const out: (SessionPin & { label: string; count: number })[] = [];
    for (const p of this.sessionPins()) {
      const same = out.find(o => this.samePlace(o, p));
      if (same) same.count++;
      else out.push({ ...p, label: p.city.replace(/ \(approximate.*/, ''), count: 1 });
    }
    return out;
  });

  // ── Site location ──
  startPlacingSite() {
    const s = this.site();
    this.siteName.set(s?.name || '');
    this.siteDraft.set(s && { lat: s.lat, lon: s.lon });
    if (s) this.targetGlobeRot = [-s.lon, -s.lat, 0];
    this.placingSite.set(true);
  }

  private placeSite(x: number, y: number, proj: d3.GeoProjection) {
    const at = proj.invert?.([x, y]);
    // outside the globe there is no place, or one that is not where the click was
    const back = at && proj(at);
    if (!at || !back || Math.hypot(back[0] - x, back[1] - y) > 1) return;
    this.siteDraft.set({ lat: +at[1].toFixed(3), lon: +at[0].toFixed(3) });
  }

  saveSite() {
    const at = this.siteDraft();
    const name = this.siteName().trim();
    if (!at || !name || this.siteSaving()) return;
    this.siteSaving.set(true);
    this.api.saveSiteLocation({ name, ...at }).subscribe({
      next: (r: any) => {
        this.siteSaving.set(false);
        this.placingSite.set(false);
        this.site.set(r.site);
        this.placeSessions(this.activeSessions());
        this.turnToPins();
      },
      error: (e) => {
        this.siteSaving.set(false);
        this.showMessage(e?.error?.message || 'The site location could not be saved.', 'error');
      },
    });
  }

  // ── Globe HUD Controls ──
  focusContinent(id: string) {
    this.selectedContinent = id;
    const c = this.continents.find(item => item.id === id);
    if (c) {
      this.targetGlobeRot = [...c.rot];
    }
  }

  zoomIn() {
    this.targetGlobeScale = Math.min(3.5, this.targetGlobeScale * 1.25);
  }

  zoomOut() {
    this.targetGlobeScale = Math.max(0.75, this.targetGlobeScale * 0.8);
  }

  resetView() {
    this.targetGlobeRot = [0, -18, 0];
    this.targetGlobeScale = 1.0;
    this.selectedContinent = 'world';
  }

  toggleAutoRotation() {
    this.isAutoRotating = !this.isAutoRotating;
  }

  countryFlag(code: string): string {
    if (!code || code.length !== 2) return '🌐';
    return code.toUpperCase().replace(/./g, c =>
      String.fromCodePoint(127397 + c.charCodeAt(0))
    );
  }

  // ── 3D Earth Animation Loop ──
  private animateGlobe() {
    this.rafId = requestAnimationFrame(() => this.animateGlobe());

    // 1. Camera target rotation lerp
    if (this.targetGlobeRot) {
      const dRot0 = ((this.targetGlobeRot[0] - this.globeRot[0] + 540) % 360) - 180;
      const dRot1 = this.targetGlobeRot[1] - this.globeRot[1];
      this.globeRot[0] += dRot0 * 0.08;
      this.globeRot[1] += dRot1 * 0.08;
      if (Math.abs(dRot0) < 0.2 && Math.abs(dRot1) < 0.2) {
        this.targetGlobeRot = null;
      }
    } else if (!this.isDragging && this.isAutoRotating && !this.hoveredPin() && !this.placingSite()) {
      this.globeRot[0] += 0.1; // Smooth continuous Earth rotation
    }

    // 2. Zoom scale lerp
    this.globeScale += (this.targetGlobeScale - this.globeScale) * 0.12;

    this.renderCanvas();
  }

  // ── Canvas Rendering Engine (Pure Orthographic Vector Earth) ──
  private renderCanvas() {
    const canvas = this.globeCanvasRef?.nativeElement;
    const container = this.globeContainerRef?.nativeElement;
    if (!canvas || !container) return;

    const W = container.clientWidth || 700;
    const H = container.clientHeight || 520;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);

    if (canvas.width !== Math.round(W * dpr) || canvas.height !== Math.round(H * dpr)) {
      canvas.width = Math.round(W * dpr);
      canvas.height = Math.round(H * dpr);
      canvas.style.width = `${W}px`;
      canvas.style.height = `${H}px`;
    }

    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    ctx.save();
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, W, H);

    const baseR = Math.min(W, H) * 0.44;
    const currentR = baseR * this.globeScale;

    // Orthographic 3D Projection
    const proj = d3.geoOrthographic()
      .scale(currentR)
      .translate([W / 2, H / 2])
      .clipAngle(90)
      .rotate(this.globeRot);

    const pCtx = d3.geoPath().projection(proj).context(ctx);

    const isFrontHemi = (lonLat: [number, number]) => {
      return d3.geoDistance(lonLat, [-this.globeRot[0], -this.globeRot[1]]) < Math.PI / 2;
    };

    // ── 1. Outer Atmospheric Halo Glow ──
    const atmoGrad = ctx.createRadialGradient(W / 2, H / 2, currentR * 0.85, W / 2, H / 2, currentR * 1.26);
    atmoGrad.addColorStop(0, 'rgba(152, 10, 187, 0.30)');
    atmoGrad.addColorStop(0.4, 'rgba(232, 121, 249, 0.10)');
    atmoGrad.addColorStop(1, 'rgba(5, 5, 7, 0)');

    ctx.beginPath();
    ctx.arc(W / 2, H / 2, currentR * 1.25, 0, Math.PI * 2);
    ctx.fillStyle = atmoGrad;
    ctx.fill();

    // ── 2. Earth Deep Cyber Ocean Sphere ──
    const oceanGrad = ctx.createRadialGradient(W / 2, H / 2, 0, W / 2, H / 2, currentR * 1.05);
    oceanGrad.addColorStop(0, '#140a20');
    oceanGrad.addColorStop(0.65, '#08050d');
    oceanGrad.addColorStop(1, '#020204');

    ctx.beginPath();
    pCtx({ type: 'Sphere' } as any);
    ctx.fillStyle = oceanGrad;
    ctx.fill();

    // ── 3. Subtle Latitude & Longitude Graticule Lines ──
    ctx.beginPath();
    pCtx(this.graticule);
    ctx.strokeStyle = 'rgba(232, 121, 249, 0.08)';
    ctx.lineWidth = 0.5;
    ctx.stroke();

    // ── 4. Real Continents & Landmasses ──
    if (this.landFeature) {
      ctx.beginPath();
      pCtx(this.landFeature);
      ctx.fillStyle = '#1b0e29';
      ctx.fill();
      ctx.strokeStyle = 'rgba(232, 121, 249, 0.48)';
      ctx.lineWidth = 0.8;
      ctx.stroke();
    }

    // ── 5. Real World Country Borders (Thin, Crisp Cyber Lines) ──
    if (this.countryBorders) {
      ctx.beginPath();
      pCtx(this.countryBorders);
      ctx.strokeStyle = 'rgba(152, 10, 187, 0.28)';
      ctx.lineWidth = 0.45;
      ctx.stroke();
    }

    // ── 6. Earth Horizon Rim Glow ──
    ctx.beginPath();
    pCtx({ type: 'Sphere' } as any);
    ctx.strokeStyle = 'rgba(232, 121, 249, 0.62)';
    ctx.lineWidth = 1.5;
    ctx.stroke();

    // ── 7. Great Circle Telemetry Arcs between Sessions ──
    const pins = this.places();
    if (pins.length > 1) {
      for (let i = 0; i < pins.length - 1; i++) {
        const p1: [number, number] = [pins[i].lon, pins[i].lat];
        const p2: [number, number] = [pins[i + 1].lon, pins[i + 1].lat];
        this.drawGreatCircleArc(ctx, proj, isFrontHemi, p1, p2);
      }
      if (pins.length > 2) {
        const pFirst: [number, number] = [pins[0].lon, pins[0].lat];
        const pLast: [number, number] = [pins[pins.length - 1].lon, pins[pins.length - 1].lat];
        this.drawGreatCircleArc(ctx, proj, isFrontHemi, pLast, pFirst);
      }
    }

    // ── 8. Real-World Session Pins & Thin Modern Icons ──
    pins.forEach(pin => {
      const pt: [number, number] = [pin.lon, pin.lat];
      if (!isFrontHemi(pt)) return;

      const xy = proj(pt);
      if (!xy) return;

      // Sessions at the same coordinates highlight together, not just the one
      // that happened to win the hover hit-test.
      const hovered = this.hoveredPin();
      const isHovered = !!hovered && this.samePlace(hovered, pin);

      // One calm ring every 3 seconds that fades in and out; by the clock, so a fast screen
      // does not speed it up, and standing still for people who turned animations off
      const pulse = this.stillMotion ? 0.5 : (performance.now() / 3000) % 1;
      const rPulse = 5 + pulse * 13;
      const alphaPulse = Math.sin(pulse * Math.PI) * 0.6;

      ctx.beginPath();
      ctx.arc(xy[0], xy[1], rPulse, 0, Math.PI * 2);
      ctx.strokeStyle = isHovered ? `rgba(244, 63, 94, ${alphaPulse})` : `rgba(45, 212, 191, ${alphaPulse})`;
      ctx.lineWidth = 1.2;
      ctx.stroke();

      // Outer Anchor Halo
      ctx.beginPath();
      ctx.arc(xy[0], xy[1], isHovered ? 6.5 : 4.5, 0, Math.PI * 2);
      ctx.fillStyle = isHovered ? 'rgba(244, 63, 94, 0.4)' : 'rgba(45, 212, 191, 0.35)';
      ctx.fill();

      // Pinpoint Core Dot
      ctx.beginPath();
      ctx.arc(xy[0], xy[1], isHovered ? 3.5 : 2.6, 0, Math.PI * 2);
      ctx.fillStyle = '#ffffff';
      ctx.fill();

      // Micro City / Country Tag Badge (Thin Icon Styling)
      const label = pin.count > 1 ? `${pin.label} (${pin.count})` : pin.label;
      ctx.font = '600 9px -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace';
      const textWidth = ctx.measureText(label).width;
      const bx = xy[0] + 7;
      const by = xy[1] - 7;

      ctx.fillStyle = isHovered ? 'rgba(30, 10, 20, 0.9)' : 'rgba(10, 10, 15, 0.90)';
      ctx.strokeStyle = isHovered ? 'rgba(244, 63, 94, 0.6)' : 'rgba(45, 212, 191, 0.35)';
      ctx.lineWidth = 0.8;
      this.drawRoundedRect(ctx, bx - 3, by - 9, textWidth + 6, 12, 3);
      ctx.fill();
      ctx.stroke();

      ctx.fillStyle = isHovered ? '#fb7185' : '#2dd4bf';
      ctx.fillText(label, bx, by);
    });

    // ── 9. The place picked for the site, not saved yet ──
    const draft = this.placingSite() ? this.siteDraft() : null;
    const dxy = draft && isFrontHemi([draft.lon, draft.lat]) ? proj([draft.lon, draft.lat]) : null;
    if (dxy) {
      ctx.beginPath();
      ctx.arc(dxy[0], dxy[1], 7, 0, Math.PI * 2);
      ctx.strokeStyle = '#fbbf24';
      ctx.lineWidth = 2;
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(dxy[0], dxy[1], 2, 0, Math.PI * 2);
      ctx.fillStyle = '#fbbf24';
      ctx.fill();
    }

    ctx.restore();
  }

  // Draw Great Circle flight path with traveling photon light packet
  private drawGreatCircleArc(
    ctx: CanvasRenderingContext2D,
    proj: d3.GeoProjection,
    isFrontHemi: (pt: [number, number]) => boolean,
    p1: [number, number],
    p2: [number, number]
  ) {
    const interp = d3.geoInterpolate(p1, p2);
    ctx.beginPath();
    let first = true;
    const steps = 24;

    for (let s = 0; s <= steps; s++) {
      const pt = interp(s / steps) as [number, number];
      if (isFrontHemi(pt)) {
        const xy = proj(pt);
        if (xy) {
          if (first) {
            ctx.moveTo(xy[0], xy[1]);
            first = false;
          } else {
            ctx.lineTo(xy[0], xy[1]);
          }
        }
      } else {
        first = true;
      }
    }
    ctx.strokeStyle = 'rgba(45, 212, 191, 0.28)';
    ctx.lineWidth = 1.0;
    ctx.setLineDash([3, 4]);
    ctx.stroke();
    ctx.setLineDash([]);

    // Animated Flying Photon Packet
    const t = this.stillMotion ? 0.5 : (performance.now() / 5000) % 1;
    const photonPt = interp(t) as [number, number];
    if (isFrontHemi(photonPt)) {
      const pxy = proj(photonPt);
      if (pxy) {
        ctx.beginPath();
        ctx.arc(pxy[0], pxy[1], 2.2, 0, Math.PI * 2);
        ctx.fillStyle = '#e879f9';
        ctx.shadowColor = '#980abb';
        ctx.shadowBlur = 6;
        ctx.fill();
        ctx.shadowBlur = 0;
      }
    }
  }

  private drawRoundedRect(ctx: CanvasRenderingContext2D, x: number, y: number, w: number, h: number, r: number) {
    ctx.beginPath();
    ctx.moveTo(x + r, y);
    ctx.lineTo(x + w - r, y);
    ctx.quadraticCurveTo(x + w, y, x + w, y + r);
    ctx.lineTo(x + w, y + h - r);
    ctx.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
    ctx.lineTo(x + r, y + h);
    ctx.quadraticCurveTo(x, y + h, x, y + h - r);
    ctx.lineTo(x, y + r);
    ctx.quadraticCurveTo(x, y, x + r, y);
    ctx.closePath();
  }

  // ── Interaction Listeners (Drag, Zoom, Proximity Hover) ──
  private setupInteractionListeners() {
    const canvas = this.globeCanvasRef?.nativeElement;
    const container = this.globeContainerRef?.nativeElement;
    if (!canvas || !container) return;

    canvas.addEventListener('mousedown', (e: MouseEvent) => {
      this.isDragging = true;
      this.targetGlobeRot = null;
      this.dragStart = { x: e.clientX, y: e.clientY };
      this.rotStart = [...this.globeRot] as [number, number, number];
      canvas.style.cursor = 'grabbing';
    });

    window.addEventListener('mouseup', () => {
      this.isDragging = false;
      this.dragStart = null;
      if (canvas) canvas.style.cursor = 'grab';
    });

    // `click` also follows a drag: only a press that stayed in place picks the site
    let pressed = { x: 0, y: 0 };
    canvas.addEventListener('mousedown', e => pressed = { x: e.clientX, y: e.clientY });
    canvas.addEventListener('click', (e: MouseEvent) => {
      if (!this.placingSite() || Math.hypot(e.clientX - pressed.x, e.clientY - pressed.y) > 4) return;
      const r = canvas.getBoundingClientRect();
      this.placeSite(e.clientX - r.left, e.clientY - r.top, this.projection(container));
    });

    canvas.addEventListener('mousemove', (e: MouseEvent) => {
      if (this.isDragging && this.dragStart) {
        const sens = 0.35 / Math.max(1, this.globeScale * 0.7);
        this.globeRot[0] = this.rotStart[0] + (e.clientX - this.dragStart.x) * sens;
        this.globeRot[1] = Math.max(-75, Math.min(75, this.rotStart[1] - (e.clientY - this.dragStart.y) * sens));
      } else {
        this.checkPinHover(e, canvas);
      }
    });

    canvas.addEventListener('mouseleave', () => {
      this.isDragging = false;
      this.dragStart = null;
      this.hoveredPin.set(null);
      this.hoveredGroup.set([]);
    });

    canvas.addEventListener('wheel', (e: WheelEvent) => {
      e.preventDefault();
      const factor = e.deltaY < 0 ? 1.12 : 0.89;
      this.targetGlobeScale = Math.max(0.75, Math.min(3.5, this.targetGlobeScale * factor));
    }, { passive: false });
  }

  private projection(container: HTMLElement): d3.GeoProjection {
    const W = container.clientWidth || 700;
    const H = container.clientHeight || 520;
    return d3.geoOrthographic()
      .scale(Math.min(W, H) * 0.44 * this.globeScale)
      .translate([W / 2, H / 2])
      .clipAngle(90)
      .rotate(this.globeRot);
  }

  private checkPinHover(e: MouseEvent, canvas: HTMLCanvasElement) {
    const container = this.globeContainerRef?.nativeElement;
    if (!container) return;

    const rect = canvas.getBoundingClientRect();
    const mx = e.clientX - rect.left;
    const my = e.clientY - rect.top;

    const W = container.clientWidth || 700;
    const H = container.clientHeight || 520;
    const proj = this.projection(container);

    let foundPin: SessionPin | null = null;
    let minDistance = 16;
    let pinScreenPos = { x: 0, y: 0 };

    for (const pin of this.sessionPins()) {
      const pt: [number, number] = [pin.lon, pin.lat];
      const distToFront = d3.geoDistance(pt, [-this.globeRot[0], -this.globeRot[1]]);
      if (distToFront >= Math.PI / 2) continue;

      const xy = proj(pt);
      if (!xy) continue;

      const dist = Math.hypot(mx - xy[0], my - xy[1]);
      if (dist < minDistance) {
        minDistance = dist;
        foundPin = pin;
        pinScreenPos = { x: xy[0], y: xy[1] };
      }
    }

    if (foundPin) {
      this.hoveredPin.set(foundPin);
      this.hoveredGroup.set(this.sessionPins().filter(p => this.samePlace(p, foundPin!)));
      canvas.style.cursor = 'pointer';

      // Keep tooltip positioned within container bounds
      const tx = Math.min(W - 250, Math.max(12, pinScreenPos.x + 14));
      const ty = Math.min(H - 160, Math.max(12, pinScreenPos.y - 45));
      this.tooltipPos = { x: tx, y: ty };
    } else {
      this.hoveredPin.set(null);
      this.hoveredGroup.set([]);
      canvas.style.cursor = this.isDragging ? 'grabbing' : 'grab';
    }
  }

  private setupResizeObserver() {
    const container = this.globeContainerRef?.nativeElement;
    if (!container) return;

    this.resizeObserver = new ResizeObserver(() => {
      this.renderCanvas();
    });
    this.resizeObserver.observe(container);
  }

  // ── Session Table Management Helpers ──
  trackByUsername(_: number, name: string): string {
    return name;
  }

  trackByIndex(i: number): number {
    return i;
  }

  trackByJti(_: number, s: any): string {
    return s.jti;
  }

  sessionUsernames(): string[] {
    const q = this.searchQuery().trim().toLowerCase();
    const names = Object.keys(this.sessionsGrouped()).sort();
    if (!q) return names;
    return names.filter(name => {
      if (name.toLowerCase().includes(q)) return true;
      return (this.sessionsGrouped()[name] || []).some((s: any) =>
        [s.ip, s.device, s.browser, s.system, s.email, s.computer, s.location?.city, s.location?.country]
          .some(v => (v || '').toLowerCase().includes(q))
      );
    });
  }

  deviceName(s: any): string {
    return [s.browser, s.system].filter(Boolean).join(' on ') || s.device || 'Unknown device';
  }

  addressKind(s: any): string {
    return ({ server: 'this server itself', private: 'local network', public: 'internet' } as Record<string, string>)[s.ip_kind]
      || 'stored at the next sign-in';
  }

  place(s: any): string {
    if (s.ip_kind === 'private' || s.ip_kind === 'server') return 'Local network';
    const l = s.location;
    return l ? [l.city, l.country].filter(Boolean).join(', ') || 'Unknown' : 'Unknown';
  }

  /** "in 3 h 5 min" for a number of seconds. */
  duration(seconds: number): string {
    const m = Math.floor(seconds / 60);
    return m < 60 ? `${m} min` : m < 1440 ? `${Math.floor(m / 60)} h ${m % 60} min` : `${Math.floor(m / 1440)} d ${Math.floor((m % 1440) / 60)} h`;
  }

  promptForceLogout(username: string) {
    this.forceLogoutConfirmUser.set(username);
  }

  cancelForceLogout() {
    this.forceLogoutConfirmUser.set('');
  }

  confirmForceLogoutSession(s: any) {
    this.api.forceLogoutSession(s.username, s.jti).subscribe({
      next: (data: any) => {
        this.forceLogoutSession.set('');
        this.showMessage(data.sessions_terminated ? `Signed out ${s.username} on ${this.deviceName(s)} (${s.ip})` : 'That session had already ended', 'success');
        this.loadActiveSessions();
      },
      error: () => {
        this.showMessage('Failed to sign out this session', 'error');
        this.forceLogoutSession.set('');
      },
    });
  }

  confirmForceLogout(username: string) {
    this.api.forceLogoutUser(username).subscribe({
      next: (data: any) => {
        this.forceLogoutConfirmUser.set('');
        this.showMessage(`${username} signed out of ${data.sessions_terminated} session(s)`, 'success');
        this.loadActiveSessions();
      },
      error: () => {
        this.showMessage('Failed to sign out user', 'error');
        this.forceLogoutConfirmUser.set('');
      }
    });
  }

  /** Date and time of Unix seconds. */
  formatTime(ts: string | number | null | undefined): string {
    const num = Number(ts);
    return num ? new Date(num * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '—';
  }

  showMessage(message: string, type: 'success' | 'error') {
    this.message.set(message);
    this.messageType.set(type);
    setTimeout(() => this.message.set(''), 5000);
  }

  toggleSessionsDrawer() {
    this.showSessionsDrawer.update(v => !v);
  }
}
