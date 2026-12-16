import { signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { of, Subject } from 'rxjs';
import { HttpClient } from '@angular/common/http';
import { Router } from '@angular/router';

import { AriaBot } from './aria-bot';
import { AuthService } from '../../services/auth/auth';

describe('AriaBot', () => {
  const ask = (url: string, features: string[]) => {
    const post = vi.fn((_url: string, _body: unknown) => of({ reply: 'network', turn: { answer: 'siem' } }));
    TestBed.resetTestingModule();
    TestBed.configureTestingModule({
      imports: [AriaBot],
      providers: [
        { provide: HttpClient, useValue: { get: () => of({}), post } },
        { provide: Router, useValue: { url, events: new Subject(), navigate: vi.fn() } },
        { provide: AuthService, useValue: { hasFeature: (f: string) => features.includes(f), currentUser: signal(null) } },
      ],
    });
    // the class only: the robot needs a canvas
    const bot = TestBed.runInInjectionContext(() => TestBed.createComponent(AriaBot).componentInstance);
    bot.sendMessage('Is it a real threat?');
    return post.mock.calls[0][0];
  };

  it('asks the NDR engine about the network and the AI Copilot about the rest', () => {
    expect(ask('/analyst/ai-activity', ['ndr', 'siem'])).toBe('/api/ndr/aria/chat');
    expect(ask('/analyst/siem-triage', ['ndr', 'siem'])).toBe('/api/v1/siem/copilot');
    expect(ask('/tenant-admin/overview', ['ndr'])).toBe('/api/ndr/aria/chat');
  });
});
