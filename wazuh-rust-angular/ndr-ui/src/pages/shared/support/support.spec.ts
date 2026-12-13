import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { of } from 'rxjs';
import { TenantSupport } from '../../tenant-admin/support/support';
import { Api } from '../../../services/api/api';
import { AuthService } from '../../../services/auth/auth';

describe('Support Center (All Roles)', () => {
  let currentUser: any = { username: 'alice', role: 'analyst', tenant_id: 'acme' };
  let createCalls: any[] = [];
  let replyCalls: any[] = [];
  let statusCalls: any[] = [];
  let forwardCalls: any[] = [];

  beforeEach(async () => {
    createCalls = [];
    replyCalls = [];
    statusCalls = [];
    forwardCalls = [];

    await TestBed.configureTestingModule({
      imports: [TenantSupport],
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        {
          provide: Api,
          useValue: {
            getSupportMessages: () => of([
              {
                id: 't1',
                tenant_id: 'acme',
                sender_username: 'alice',
                sender_role: 'analyst',
                subject: 'Sensor heartbeat dropped',
                category: 'Sensor',
                message: 'ProVigil Scout stopped sending',
                status: 'open',
                priority: 'high',
                context_ref: 'sensor:scout-1',
                admin_reply: '',
                replied_by: '',
                forwarded: 0,
                forwarded_by: '',
                deleted: 0,
                reply_count: 0,
                created_at: '2026-12-13 08:00:00',
                updated_at: '2026-12-13 08:00:00',
                replied_at: '',
                forwarded_at: '',
              },
              {
                id: 't2',
                tenant_id: 'beta',
                sender_username: 'bob',
                sender_role: 'tenant_admin',
                subject: 'Escalated SIEM parser question',
                category: 'SIEM / Logs',
                message: 'Need custom decoder',
                status: 'forwarded',
                priority: 'urgent',
                admin_reply: '',
                replied_by: '',
                forwarded: 1,
                forwarded_by: 'bob',
                deleted: 0,
                reply_count: 1,
                created_at: '2026-12-13 07:00:00',
                updated_at: '2026-12-13 07:30:00',
                replied_at: '',
                forwarded_at: '2026-12-13 07:30:00',
              },
            ]),
            getSupportThread: () => of([]),
            createSupportMessage: (data: any) => {
              createCalls.push(data);
              return of({ status: 'ok', id: 'new-1', message: 'Support request sent' });
            },
            replySupportMessage: (id: string, reply: string, isInternal = false) => {
              replyCalls.push({ id, reply, isInternal });
              return of({ status: 'ok', message: isInternal ? 'Internal note added' : 'Reply sent' });
            },
            updateSupportStatus: (id: string, data: any) => {
              statusCalls.push({ id, data });
              return of({ status: 'ok', message: 'Ticket updated' });
            },
            forwardSupportMessage: (id: string, note = '') => {
              forwardCalls.push({ id, note });
              return of({ status: 'ok', message: 'Forwarded' });
            },
            reviewSupportMessage: () => of({ status: 'ok' }),
            deleteSupportMessage: () => of({ status: 'ok' }),
          },
        },
        {
          provide: AuthService,
          useValue: {
            getUser: () => currentUser,
          },
        },
      ],
    }).compileComponents();
  });

  it('allows analyst to apply template, submit ticket with priority/context, reply, and resolve', () => {
    currentUser = { username: 'alice', role: 'analyst', tenant_id: 'acme' };
    const fixture: ComponentFixture<TenantSupport> = TestBed.createComponent(TenantSupport);
    const comp = fixture.componentInstance;
    fixture.detectChanges();

    expect(comp.canSubmitRequest).toBe(true);
    expect(comp.isManager).toBe(false);

    comp.applyTemplate(comp.quickTemplates[0]);
    comp.contextRef = 'sensor:scout-1';
    comp.submitSupportRequest();
    expect(createCalls.length).toBe(1);
    expect(createCalls[0].priority).toBe('high');
    expect(createCalls[0].context_ref).toBe('sensor:scout-1');

    const t1 = comp.messages.find(m => m.id === 't1')!;
    comp.replyDraft = 'Still offline after restart';
    comp.replyIsInternal = true; // non-manager cannot send internal notes
    comp.sendThreadReply(t1);
    expect(replyCalls[0]).toEqual({ id: 't1', reply: 'Still offline after restart', isInternal: false });

    comp.setTicketStatus(t1, 'resolved');
    expect(statusCalls[0]).toEqual({ id: 't1', data: { status: 'resolved' } });
  });

  it('allows tenant admin to submit direct platform ticket, add internal note, and escalate with note', () => {
    currentUser = { username: 'tadmin', role: 'tenant_admin', tenant_id: 'acme' };
    const fixture = TestBed.createComponent(TenantSupport);
    const comp = fixture.componentInstance;
    fixture.detectChanges();

    expect(comp.isTenantAdmin).toBe(true);
    expect(comp.canSubmitRequest).toBe(true);

    const t1 = comp.messages.find(m => m.id === 't1')!;
    comp.replyDraft = 'Checking backend logs before escalating';
    comp.replyIsInternal = true;
    comp.sendThreadReply(t1);
    expect(replyCalls[0]).toEqual({ id: 't1', reply: 'Checking backend logs before escalating', isInternal: true });

    comp.escalationNote = 'Urgent customer impact';
    comp.forwardMessage(t1);
    expect(forwardCalls[0]).toEqual({ id: 't1', note: 'Urgent customer impact' });
  });

  it('filters tickets by search, status, priority, and tenant for super admin', () => {
    currentUser = { username: 'root', role: 'super_admin', tenant_id: 'default' };
    const fixture = TestBed.createComponent(TenantSupport);
    const comp = fixture.componentInstance;
    fixture.detectChanges();

    expect(comp.isSuperAdmin).toBe(true);
    expect(comp.canSubmitRequest).toBe(false);
    expect(comp.availableTenants).toEqual(['acme', 'beta']);

    comp.tenantFilter = 'beta';
    expect(comp.filteredMessages.length).toBe(1);
    expect(comp.filteredMessages[0].id).toBe('t2');

    comp.tenantFilter = 'all';
    comp.priorityFilter = 'urgent';
    expect(comp.filteredMessages.map(m => m.id)).toEqual(['t2']);
  });
});
