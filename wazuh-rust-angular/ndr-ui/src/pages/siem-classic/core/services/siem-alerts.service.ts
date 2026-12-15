import { Injectable, inject } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable, Subject, BehaviorSubject } from 'rxjs';
import { Alert } from '../../models/siem.models';

@Injectable({
  providedIn: 'root'
})
export class SiemAlertsService {
  private http = inject(HttpClient);
  private apiUrl = '';
  private wsUrl = typeof window !== 'undefined'
    ? `${window.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${window.location.host}/ws/alerts?view=list`
    : '/ws/alerts?view=list';

  private alertStream$ = new Subject<Alert>();
  private wsConnected$ = new BehaviorSubject<boolean>(false);
  private socket?: WebSocket;

  constructor() {
    this.initWebSocket();
  }

  /** The newest alerts in their short form (`partial`); `q` searches every stored alert. */
  getAlerts(limit: number = 50, minLevel: number = 0, maxLevel: number = 255, q: string = '', hidden: boolean = false): Observable<Alert[]> {
    return this.http.get<Alert[]>(`${this.apiUrl}/api/v1/alerts`, { params: { view: 'list', limit, min_level: minLevel, max_level: maxLevel, q, hidden } });
  }

  /** The whole alert of a short one. */
  getAlert(a: Alert): Observable<Alert> {
    return this.http.get<Alert>(`${this.apiUrl}/api/v1/alerts/${encodeURIComponent(a.id)}`, { params: { at: Date.parse(a.timestamp) } });
  }

  getAlertStream(): Observable<Alert> {
    return this.alertStream$.asObservable();
  }

  getWsConnected(): Observable<boolean> {
    return this.wsConnected$.asObservable();
  }

  private initWebSocket() {
    if (typeof window === 'undefined') return;
    try {
      this.socket = new WebSocket(this.wsUrl);
      this.socket.onopen = () => {
        this.wsConnected$.next(true);
      };
      this.socket.onmessage = (event) => {
        try {
          const alert = JSON.parse(event.data);
          if (alert.code === 'NO_LIVE_PAGE') { this.socket!.onclose = null; return; } // asking again answers the same
          this.alertStream$.next(alert);
        } catch {}
      };
      this.socket.onclose = () => {
        this.wsConnected$.next(false);
        setTimeout(() => this.initWebSocket(), 5000);
      };
      this.socket.onerror = () => {
        this.wsConnected$.next(false);
      };
    } catch {}
  }
}
