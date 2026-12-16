import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable, interval, Subject } from 'rxjs';
import { switchMap, takeUntil } from 'rxjs/operators';

export interface AriaMessage {
  role: 'user' | 'assistant';
  content: string;
  timestamp: Date;
  emotion?: string;
  alertCard?: any;
  actions?: string[];
}

@Injectable({ providedIn: 'root' })
export class AriaService {

  private destroy$ = new Subject<void>();

  /** Pages call ask(); the ARIA widget opens itself and sends the question. */
  readonly askRequests$ = new Subject<string>();

  constructor(private http: HttpClient) {}

  // the NDR engine's ARIA, which knows the network alerts (siem-api's /api/aria is the SIEM's AI Copilot)
  chat(message: string, history: any[]): Observable<any> {
    return this.http.post('/api/ndr/aria/chat', { message, history });
  }

  ask(question: string) {
    this.askRequests$.next(question);
  }

  getStatus(): Observable<any> {
    return this.http.get('/api/ndr/aria/status');
  }

  pollStatus(intervalMs = 30000): Observable<any> {
    return interval(intervalMs).pipe(
      switchMap(() => this.getStatus()),
      takeUntil(this.destroy$)
    );
  }

  destroy() {
    this.destroy$.next();
    this.destroy$.complete();
  }
}
