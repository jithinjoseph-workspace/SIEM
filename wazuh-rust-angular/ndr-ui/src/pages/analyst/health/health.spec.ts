import { ComponentFixture, TestBed } from '@angular/core/testing';
import { of } from 'rxjs';
import { Health } from './health';
import { Api } from '../../../services/api/api';
import { AuthService } from '../../../services/auth/auth';
import { ArkimeService } from '../../../services/arkime/arkime';

describe('Health (Sensor Health Monitor)', () => {
  let component: Health;
  let fixture: ComponentFixture<Health>;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [Health],
      providers: [
        {
          provide: Api,
          useValue: {
            getNdrHealth: () => of({ events_total: 100, hits_total: 2, events_1h: 10, sessions: 5, sigma_rules: 40 }),
            getSensorKeys: () => of([]),
          },
        },
        {
          provide: AuthService,
          useValue: {
            getUser: () => ({ tenant_id: 'default' }),
          },
        },
        {
          provide: ArkimeService,
          useValue: {},
        },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(Health);
    component = fixture.componentInstance;
    fixture.detectChanges();
  });

  it('renders only ProVigil Sentry and ProVigil Scout without IDS or EVE', () => {
    expect(component.services.map((s) => s.name)).toEqual(['ProVigil Sentry', 'ProVigil Scout']);
    const text = (fixture.nativeElement as HTMLElement).textContent || '';
    expect(text).toContain('ProVigil Sentry');
    expect(text).toContain('ProVigil Scout');
    expect(text).not.toContain('IDS');
    expect(text).not.toContain('EVE');
    expect(text).not.toContain('Telemetry Pipeline');
    expect(text).not.toContain('PCAP Engine');
  });
});
