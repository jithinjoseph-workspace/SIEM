import { ComponentFixture, TestBed } from '@angular/core/testing';

import { Soar } from './soar';

describe('Soar', () => {
  let component: Soar;
  let fixture: ComponentFixture<Soar>;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [Soar]
    })
    .compileComponents();

    fixture = TestBed.createComponent(Soar);
    component = fixture.componentInstance;
    await fixture.whenStable();
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('offers only the tools the licence opens', () => {
    // what the server answers for NDR + SOAR
    component.locked.set({
      integrations: { crowdstrike: 'EDR', defender_endpoint: 'EDR', sentinelone: 'EDR', virustotal: 'Threat Intelligence' },
      actions: { edr_isolate: 'EDR', virustotal: 'Threat Intelligence', entra_disable_user: 'SIEM or UEBA' },
      conditions: { rule_level: 'SIEM or EDR', rule_group: 'SIEM or EDR', threat_intel: 'Threat Intelligence' },
    });
    expect(component.integrationsByGroup('edr')).toEqual([]);
    expect(component.integrationsByGroup('switch').length).toBe(4);
    const actions = component.stepActionsFor('create_case').map(a => a.value);
    expect(actions).toContain('block_ip');
    expect(actions).not.toContain('edr_isolate');
    expect(component.stepActionsFor('edr_isolate').map(a => a.value)).toContain('edr_isolate'); // a saved one stays visible
    expect(component.condFieldsFor('score').map(f => f.value)).not.toContain('rule_level');
    expect(component.licensedStarters().map(s => s.action)).toEqual(['pagerduty']);
  });
});
