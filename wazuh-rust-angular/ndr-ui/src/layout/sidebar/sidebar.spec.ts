import { ComponentFixture, TestBed } from '@angular/core/testing';

import { provideRouter } from '@angular/router';
import { Sidebar } from './sidebar';
import { AuthService } from '../../services/auth/auth';

describe('Sidebar', () => {
  let component: Sidebar;
  let fixture: ComponentFixture<Sidebar>;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [Sidebar],
      providers: [provideRouter([])],
    })
    .compileComponents();
    vi.spyOn(TestBed.inject(AuthService), 'getUser').mockReturnValue({ role: 'analyst', permissions: ['all'], features: ['edr', 'soar'] } as any);

    fixture = TestBed.createComponent(Sidebar);
    component = fixture.componentInstance;
    await fixture.whenStable();
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('shows a heading per product of the licence', () => {
    const text = (css: string) => [...fixture.nativeElement.querySelectorAll(css)].map((e: any) => e.textContent.trim());
    expect(text('.nav-product')).toEqual(['EDR', 'SOAR']);
    expect(text('.nav-label')).toContain('Cases & Playbooks');
    expect(text('.nav-label')).not.toContain('Telemetry');
  });
});
