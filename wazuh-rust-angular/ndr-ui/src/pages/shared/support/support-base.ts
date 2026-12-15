import { ChangeDetectorRef, Directive, OnDestroy, OnInit } from '@angular/core';
import {
  AlertTriangle,
  CheckCircle,
  Clock,
  Filter,
  Forward,
  Inbox,
  Lock,
  MessageCircle,
  Plus,
  RefreshCcw,
  Reply,
  Search,
  Send,
  ShieldCheck,
  Sparkles,
  Tag,
  Trash2,
  X,
} from 'lucide-angular';
import { Subscription, timer } from 'rxjs';
import { timeout } from 'rxjs/operators';
import { Api, SupportMessage, SupportReply } from '../../../services/api/api';
import { AuthService } from '../../../services/auth/auth';

export interface SupportMessageView extends SupportMessage {
  statusLabelText: string;
  priorityLabelText: string;
  formattedCreatedAt: string;
  formattedRepliedAt: string;
  formattedUpdatedAt: string;
  relativeTimeText: string;
}

export interface SupportTemplate {
  id: string;
  label: string;
  category: string;
  priority: 'low' | 'normal' | 'high' | 'urgent';
  subject: string;
  message: string;
}

@Directive()
export abstract class SupportBase implements OnInit, OnDestroy {
  messages: SupportMessageView[] = [];
  loading = false;
  error = '';
  actionMessage = '';

  // Create ticket modal state
  showCreateModal = false;
  subject = '';
  category = 'General';
  priority: 'low' | 'normal' | 'high' | 'urgent' = 'normal';
  contextRef = '';
  message = '';

  // Filters & search
  searchQuery = '';
  statusFilter: 'all' | 'open' | 'in_progress' | 'replied' | 'resolved' = 'all';
  priorityFilter: 'all' | 'urgent' | 'high' | 'normal' | 'low' = 'all';
  tenantFilter = 'all';

  // Split-pane selection & conversation thread
  selectedId = '';
  threadReplies: SupportReply[] = [];
  threadLoading = false;
  replyDraft = '';
  replyIsInternal = false;
  showForwardModal = false;
  escalationNote = '';

  busyAction: { id: string; action: string } | null = null;
  private refreshSub?: Subscription;
  private locallyTrackedUntil: Record<string, number> = {};

  categories = ['General', 'Access', 'Alert Review', 'Sensor', 'Incident', 'SIEM / Logs', 'Billing / License', 'Other'];
  priorities: { value: 'low' | 'normal' | 'high' | 'urgent'; label: string }[] = [
    { value: 'low', label: 'Low' },
    { value: 'normal', label: 'Normal' },
    { value: 'high', label: 'High' },
    { value: 'urgent', label: 'Urgent' },
  ];

  quickTemplates: SupportTemplate[] = [
    {
      id: 'sensor-offline',
      label: 'Sensor Offline',
      category: 'Sensor',
      priority: 'high',
      subject: 'Sensor heartbeat stopped / offline',
      message: 'Sensor name / key prefix:\nLast seen time:\nObserved symptoms on host:',
    },
    {
      id: 'fp-tuning',
      label: 'False Positive Tuning',
      category: 'Alert Review',
      priority: 'normal',
      subject: 'False positive alert suppression / rule tuning',
      message: 'Rule / Signature name:\nSource / Destination IP or Host:\nReason this traffic is expected:',
    },
    {
      id: 'access-req',
      label: 'Access & Permissions',
      category: 'Access',
      priority: 'normal',
      subject: 'Request page or sensor access update',
      message: 'Target account:\nPages / sensors needed:\nBusiness justification:',
    },
    {
      id: 'siem-logs',
      label: 'SIEM Ingestion',
      category: 'SIEM / Logs',
      priority: 'high',
      subject: 'Log source ingestion or parser issue',
      message: 'Source type (Syslog / Agent / Beats / M365):\nDevice / Host IP:\nSample log line or error:',
    },
  ];

  cannedReplies = [
    'We are investigating this now and will update you shortly.',
    'Could you share the affected sensor/host ID and approximate timestamp?',
    'This has been resolved — please verify on your side and mark the ticket resolved.',
  ];

  SendIcon = Send;
  RefreshIcon = RefreshCcw;
  ReplyIcon = Reply;
  TrashIcon = Trash2;
  ForwardIcon = Forward;
  CheckIcon = CheckCircle;
  InboxIcon = Inbox;
  MessageIcon = MessageCircle;
  ShieldIcon = ShieldCheck;
  SearchIcon = Search;
  PlusIcon = Plus;
  XIcon = X;
  LockIcon = Lock;
  SparklesIcon = Sparkles;
  AlertIcon = AlertTriangle;
  ClockIcon = Clock;
  FilterIcon = Filter;
  TagIcon = Tag;

  constructor(
    protected api: Api,
    protected auth: AuthService,
    protected cdr: ChangeDetectorRef
  ) {}

  ngOnInit(): void {
    this.loadSupportMessages();
    this.refreshSub = timer(12000, 12000).subscribe(() => this.loadSupportMessages(true));
  }

  ngOnDestroy(): void {
    this.refreshSub?.unsubscribe();
  }

  get user(): any {
    return this.auth.getUser();
  }

  get isTenantAdmin(): boolean {
    return this.user?.role === 'tenant_admin';
  }

  get isSuperAdmin(): boolean {
    return this.user?.role === 'super_admin' || this.user?.role === 'admin';
  }

  get isManager(): boolean {
    return this.isTenantAdmin || this.isSuperAdmin;
  }

  // Analysts, viewers, senior analysts, AND tenant admins can open new tickets.
  get canSubmitRequest(): boolean {
    return !this.isSuperAdmin;
  }

  get pageTitle(): string {
    if (this.isSuperAdmin) return 'Platform Support & Escalations';
    if (this.isTenantAdmin) return 'Tenant Support Center';
    return 'Support center';
  }

  get pageDescription(): string {
    if (this.isSuperAdmin) {
      return 'Triage escalated tenant tickets, add internal notes, and track SLA responses across organizations.';
    }
    if (this.isTenantAdmin) {
      return 'Resolve user tickets in-thread, escalate critical issues to Super Admin, or open direct platform requests.';
    }
    return 'Submit support tickets with quick templates, attach alert/sensor context, and chat in real time with your admin.';
  }

  get openCount(): number {
    return this.messages.filter(i => i.status === 'open' || i.status === 'forwarded').length;
  }

  get inProgressCount(): number {
    return this.messages.filter(i => i.status === 'reviewed' || i.status === 'in_progress' || i.status === 'replied').length;
  }

  get urgentCount(): number {
    return this.messages.filter(i => (i.priority === 'urgent' || i.priority === 'high') && i.status !== 'resolved' && i.status !== 'closed').length;
  }

  get resolvedCount(): number {
    return this.messages.filter(i => i.status === 'resolved' || i.status === 'closed').length;
  }

  get forwardedCount(): number {
    return this.messages.filter(i => i.forwarded).length;
  }

  get availableTenants(): string[] {
    return Array.from(new Set(this.messages.map(m => m.tenant_id).filter(Boolean))).sort();
  }

  get filteredMessages(): SupportMessageView[] {
    const q = this.searchQuery.trim().toLowerCase();
    return this.messages.filter(item => {
      if (this.statusFilter !== 'all') {
        if (this.statusFilter === 'open' && item.status !== 'open' && item.status !== 'forwarded') return false;
        if (this.statusFilter === 'in_progress' && item.status !== 'reviewed' && item.status !== 'in_progress') return false;
        if (this.statusFilter === 'replied' && item.status !== 'replied') return false;
        if (this.statusFilter === 'resolved' && item.status !== 'resolved' && item.status !== 'closed') return false;
      }
      if (this.priorityFilter !== 'all' && (item.priority || 'normal') !== this.priorityFilter) return false;
      if (this.isSuperAdmin && this.tenantFilter !== 'all' && item.tenant_id !== this.tenantFilter) return false;
      if (q) {
        const hay = `${item.subject} ${item.message} ${item.sender_username} ${item.category} ${item.tenant_id} ${item.context_ref || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  get selectedMessage(): SupportMessageView | null {
    const list = this.filteredMessages;
    if (!list.length) return null;
    return list.find(m => m.id === this.selectedId) || list[0];
  }

  loadSupportMessages(silent = false): void {
    if (!silent) this.loading = true;
    this.error = '';

    this.api.getSupportMessages().pipe(timeout(12000)).subscribe({
      next: messages => {
        this.messages = this.mergePendingMessages(messages);
        this.loading = false;
        const current = this.selectedMessage;
        if (current && current.id !== this.selectedId) {
          this.selectMessage(current);
        } else if (current && !silent) {
          this.loadThread(current.id);
        }
        this.cdr.detectChanges();
      },
      error: error => {
        this.error = error?.error?.message || error?.message || 'Unable to load support messages.';
        this.loading = false;
        this.cdr.detectChanges();
      },
    });
  }

  selectMessage(item: SupportMessageView): void {
    this.selectedId = item.id;
    this.showForwardModal = false;
    this.escalationNote = '';
    this.loadThread(item.id);
    this.cdr.detectChanges();
  }

  loadThread(ticketId: string): void {
    if (!ticketId || ticketId.startsWith('pending-')) {
      this.threadReplies = [];
      return;
    }
    this.threadLoading = true;
    this.api.getSupportThread(ticketId).pipe(timeout(10000)).subscribe({
      next: replies => {
        if (this.selectedId === ticketId || this.selectedMessage?.id === ticketId) {
          this.threadReplies = replies;
        }
        this.threadLoading = false;
        this.cdr.detectChanges();
      },
      error: () => {
        this.threadLoading = false;
        this.cdr.detectChanges();
      },
    });
  }

  openCreateModal(): void {
    this.showCreateModal = true;
    this.error = '';
    this.cdr.detectChanges();
  }

  closeCreateModal(): void {
    this.showCreateModal = false;
    this.cdr.detectChanges();
  }

  applyTemplate(tpl: SupportTemplate): void {
    this.category = tpl.category;
    this.priority = tpl.priority;
    this.subject = tpl.subject;
    this.message = tpl.message;
    this.cdr.detectChanges();
  }

  applyCannedReply(text: string): void {
    this.replyDraft = this.replyDraft.trim() ? `${this.replyDraft.trim()}\n${text}` : text;
    this.cdr.detectChanges();
  }

  submitSupportRequest(): void {
    const subject = this.subject.trim();
    const message = this.message.trim();
    if (!subject || !message) {
      this.error = 'Subject and message are required.';
      return;
    }

    const optimisticId = `pending-${Date.now()}`;
    const optimisticMessage = this.enrichMessage(
      this.buildLocalMessage(optimisticId, subject, this.category, message, 'sending', this.priority, this.contextRef.trim())
    );
    this.messages = [optimisticMessage, ...this.messages];
    this.selectedId = optimisticId;
    this.locallyTrackedUntil[optimisticId] = Date.now() + 60000;
    this.busyAction = { id: 'new', action: 'send' };
    this.error = '';
    this.actionMessage = '';
    this.cdr.detectChanges();

    this.api.createSupportMessage({
      subject,
      category: this.category,
      message,
      priority: this.priority,
      context_ref: this.contextRef.trim(),
    }).pipe(timeout(12000)).subscribe({
      next: response => {
        this.busyAction = null;
        if (response?.status === 'ok') {
          this.subject = '';
          this.category = 'General';
          this.priority = 'normal';
          this.contextRef = '';
          this.message = '';
          this.showCreateModal = false;
          this.actionMessage = this.isTenantAdmin
            ? 'Platform ticket submitted to Super Admin.'
            : (response.message || 'Support request sent.');
          const savedId = response.id || optimisticId;
          delete this.locallyTrackedUntil[optimisticId];
          this.locallyTrackedUntil[savedId] = Date.now() + 60000;
          this.replaceLocalMessage(optimisticId, this.enrichMessage({
            ...optimisticMessage,
            id: savedId,
            status: 'open',
            forwarded: this.isTenantAdmin ? 1 : 0,
            updated_at: new Date().toISOString(),
          }));
          this.selectedId = savedId;
          this.threadReplies = [];
          this.cdr.detectChanges();
          this.loadSupportMessages(true);
        } else {
          this.removeLocalMessage(optimisticId);
          this.error = response?.message || 'Failed to send support request.';
          this.cdr.detectChanges();
        }
      },
      error: error => {
        this.busyAction = null;
        this.replaceLocalMessage(optimisticId, this.enrichMessage({
          ...optimisticMessage,
          status: 'syncing',
          updated_at: new Date().toISOString(),
        }));
        this.error = error?.error?.message || error?.message || 'Support request is still syncing. Use Refresh to confirm.';
        this.cdr.detectChanges();
      },
    });
  }

  sendThreadReply(item: SupportMessage): void {
    const text = this.replyDraft.trim();
    if (!text) {
      this.error = 'Please enter a message before sending.';
      return;
    }
    const isInternal = this.isManager && this.replyIsInternal;
    this.busyAction = { id: item.id, action: 'reply' };
    this.error = '';
    this.cdr.detectChanges();

    this.api.replySupportMessage(item.id, text, isInternal).pipe(timeout(12000)).subscribe({
      next: (res: any) => {
        this.busyAction = null;
        if (res?.status === 'ok') {
          this.replyDraft = '';
          this.replyIsInternal = false;
          this.actionMessage = res.message || 'Reply sent.';
          this.applyActionLocally(item, 'reply', text, isInternal);
          this.loadThread(item.id);
          this.loadSupportMessages(true);
        } else {
          this.error = res?.message || 'Failed to send reply.';
        }
        this.cdr.detectChanges();
      },
      error: err => {
        this.busyAction = null;
        this.error = err?.error?.message || err?.message || 'Failed to send reply.';
        this.cdr.detectChanges();
      },
    });
  }

  setTicketStatus(item: SupportMessage, status: string): void {
    this.runMessageAction(item, 'status', () => this.api.updateSupportStatus(item.id, { status }), () => {
      const next: SupportMessage = { ...item, status, updated_at: new Date().toISOString() };
      this.replaceLocalMessage(item.id, this.enrichMessage(next));
    });
  }

  setTicketPriority(item: SupportMessage, priority: string): void {
    this.runMessageAction(item, 'priority', () => this.api.updateSupportStatus(item.id, { priority }), () => {
      const next: SupportMessage = { ...item, priority, updated_at: new Date().toISOString() };
      this.replaceLocalMessage(item.id, this.enrichMessage(next));
    });
  }

  reviewMessage(item: SupportMessage): void {
    this.runMessageAction(item, 'review', () => this.api.reviewSupportMessage(item.id));
  }

  forwardMessage(item: SupportMessage): void {
    const note = this.escalationNote.trim();
    this.runMessageAction(item, 'forward', () => this.api.forwardSupportMessage(item.id, note), () => {
      this.showForwardModal = false;
      this.escalationNote = '';
      this.loadThread(item.id);
    });
  }

  deleteMessage(item: SupportMessage): void {
    this.runMessageAction(item, 'delete', () => this.api.deleteSupportMessage(item.id));
  }

  canReplyToTicket(item: SupportMessage): boolean {
    if (this.isManager) return true;
    const uname = this.user?.username || this.user?.sub || '';
    return item.sender_username === uname && item.status !== 'closed';
  }

  isBusy(item: SupportMessage, action?: string): boolean {
    return !!this.busyAction
      && this.busyAction.id === item.id
      && (!action || this.busyAction.action === action);
  }

  statusLabel(item: SupportMessage): string {
    if (item.forwarded && item.status === 'forwarded') return 'Escalated';
    switch (item.status) {
      case 'sending': return 'Sending';
      case 'syncing': return 'Syncing';
      case 'reviewed': return 'Reviewed';
      case 'in_progress': return 'In Progress';
      case 'replied': return 'Replied';
      case 'resolved': return 'Resolved';
      case 'closed': return 'Closed';
      case 'deleted': return 'Deleted';
      default: return 'Open';
    }
  }

  priorityLabel(priority?: string): string {
    switch ((priority || 'normal').toLowerCase()) {
      case 'urgent': return 'Urgent';
      case 'high': return 'High';
      case 'low': return 'Low';
      default: return 'Normal';
    }
  }

  formatDate(value: string): string {
    if (!value) return '—';
    const normalized = value.includes('T') ? value : value.replace(' ', 'T');
    const parsed = new Date(/Z$|[+-]\d{2}:\d{2}$/.test(normalized) ? normalized : `${normalized}Z`);
    if (Number.isNaN(parsed.getTime())) return value;
    return parsed.toLocaleString();
  }

  formatRelative(value: string): string {
    if (!value) return '';
    const normalized = value.includes('T') ? value : value.replace(' ', 'T');
    const parsed = new Date(/Z$|[+-]\d{2}:\d{2}$/.test(normalized) ? normalized : `${normalized}Z`);
    if (Number.isNaN(parsed.getTime())) return '';
    const mins = Math.floor((Date.now() - parsed.getTime()) / 60000);
    if (mins < 1) return 'Just now';
    if (mins < 60) return `${mins}m ago`;
    const hrs = Math.floor(mins / 60);
    if (hrs < 24) return `${hrs}h ago`;
    return `${Math.floor(hrs / 24)}d ago`;
  }

  trackMessage(_index: number, item: SupportMessage): string {
    return item.id;
  }

  private runMessageAction(
    item: SupportMessage,
    action: string,
    request: () => any,
    afterSuccess?: () => void
  ): void {
    this.busyAction = { id: item.id, action };
    this.error = '';
    this.actionMessage = '';
    this.cdr.detectChanges();

    request().pipe(timeout(12000)).subscribe({
      next: (response: any) => {
        this.busyAction = null;
        if (response?.status === 'ok') {
          this.applyActionLocally(item, action);
          this.actionMessage = response.message || 'Support request updated.';
          afterSuccess?.();
          this.cdr.detectChanges();
          this.loadSupportMessages(true);
        } else {
          this.error = response?.message || 'Support action failed.';
          this.cdr.detectChanges();
        }
      },
      error: (error: any) => {
        this.busyAction = null;
        this.error = error?.error?.message || error?.message || 'Support action failed.';
        this.cdr.detectChanges();
      },
    });
  }

  private buildLocalMessage(
    id: string,
    subject: string,
    category: string,
    message: string,
    status: string,
    priority: string,
    contextRef: string
  ): SupportMessage {
    const now = new Date().toISOString();
    const user = this.user || {};
    return {
      id,
      tenant_id: user.tenant_id || '',
      sender_username: user.username || user.sub || 'me',
      sender_role: user.role || '',
      subject,
      category,
      message,
      status,
      admin_reply: '',
      replied_by: '',
      forwarded: 0,
      forwarded_by: '',
      deleted: 0,
      priority,
      context_ref: contextRef,
      assigned_to: '',
      resolved_by: '',
      reply_count: 0,
      created_at: now,
      updated_at: now,
      replied_at: '',
      forwarded_at: '',
    };
  }

  private replaceLocalMessage(id: string, next: SupportMessageView): void {
    this.messages = this.messages.map(item => item.id === id ? next : item);
  }

  private removeLocalMessage(id: string): void {
    delete this.locallyTrackedUntil[id];
    this.messages = this.messages.filter(item => item.id !== id);
  }

  private mergePendingMessages(messages: SupportMessage[]): SupportMessageView[] {
    const now = Date.now();
    const backendIds = new Set(messages.map(item => item.id));
    for (const id of Object.keys(this.locallyTrackedUntil)) {
      if (backendIds.has(id) || this.locallyTrackedUntil[id] < now) {
        delete this.locallyTrackedUntil[id];
      }
    }

    const localMessages = this.messages.filter(item =>
      !backendIds.has(item.id) && (
        (item.id.startsWith('pending-') && (item.status === 'sending' || item.status === 'syncing')) ||
        (this.locallyTrackedUntil[item.id] || 0) > now
      )
    );
    return [...localMessages, ...messages.map(m => this.enrichMessage(m))];
  }

  private applyActionLocally(item: SupportMessage, action: string, replyText = '', isInternal = false): void {
    const updatedAt = new Date().toISOString();
    if (action === 'delete') {
      this.removeLocalMessage(item.id);
      return;
    }

    const next: SupportMessage = {
      ...item,
      updated_at: updatedAt,
    };

    if (action === 'review') next.status = 'reviewed';
    if (action === 'forward') {
      next.status = 'forwarded';
      next.forwarded = 1;
      next.forwarded_by = this.user?.username || item.forwarded_by;
      next.forwarded_at = updatedAt;
    }
    if (action === 'reply') {
      next.reply_count = (item.reply_count || 0) + 1;
      if (!isInternal) {
        if (this.isManager) {
          next.status = 'replied';
          next.admin_reply = replyText;
          next.replied_by = this.user?.username || item.replied_by;
          next.replied_at = updatedAt;
        } else {
          next.status = 'open';
        }
      }
    }

    this.replaceLocalMessage(item.id, this.enrichMessage(next));
  }

  private enrichMessage(item: SupportMessage): SupportMessageView {
    return {
      ...item,
      priority: item.priority || 'normal',
      statusLabelText: this.statusLabel(item),
      priorityLabelText: this.priorityLabel(item.priority),
      formattedCreatedAt: this.formatDate(item.created_at),
      formattedRepliedAt: this.formatDate(item.replied_at),
      formattedUpdatedAt: this.formatDate(item.updated_at),
      relativeTimeText: this.formatRelative(item.updated_at || item.created_at),
    };
  }
}
