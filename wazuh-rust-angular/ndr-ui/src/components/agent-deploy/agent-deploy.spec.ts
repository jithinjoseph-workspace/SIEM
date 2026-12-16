import { TestBed } from '@angular/core/testing';
import { of } from 'rxjs';
import { AgentDeploy } from './agent-deploy';
import { AgentDeployService } from '../../services/siem/agent-deploy';
import { SiemService } from '../../services/siem/siem.service';

describe('agent deploy window', () => {
  const realFetch = globalThis.fetch;
  afterEach(() => { globalThis.fetch = realFetch; });

  async function open(server_name: string) {
    const info = { server_name, lan_ip: '10.0.0.5', manager_url: 'http://10.0.0.5:8088', https_url: 'https://10.0.0.5:8443', grpc_url: 'https://10.0.0.5:8089', ca_pem: 'CA', agent_files: {} };
    globalThis.fetch = (async () => ({ ok: true, json: async () => info })) as any;
    TestBed.configureTestingModule({
      imports: [AgentDeploy],
      providers: [
        { provide: AgentDeployService, useValue: { tenantKey: () => of({ key: 'k', tenant: 't' }) } },
        { provide: SiemService, useValue: { getGroups: () => of([]), getAgents: () => of([]) } },
      ],
    }).overrideComponent(AgentDeploy, { set: { template: '' } });
    const c = TestBed.createComponent(AgentDeploy).componentInstance;
    c.ngOnInit();
    await new Promise(r => setTimeout(r, 20));
    return c;
  }

  it('a cloud server: the box and the command have its DNS name', async () => {
    const c = await open('soc.example.com');
    expect(c.deployManagerUrl()).toBe('https://soc.example.com:8443');
    expect(c.deployInstallCommand()).toContain('https://soc.example.com:8443');
    expect(c.deployInstallCommand()).not.toContain('10.0.0.5');
    c.deployManagerUrl.set('https://other.example.com:8443');
    expect(c.deployInstallCommand()).toContain('https://other.example.com:8443');
  });

  it('no DNS name: the address of the server', async () => {
    const c = await open('');
    expect(c.deployManagerUrl()).toBe('https://10.0.0.5:8443');
    expect(c.deployInstallCommand()).toContain('https://10.0.0.5:8443');
  });
});
