import { Component, ChangeDetectionStrategy, ViewEncapsulation, OnInit, OnDestroy, Renderer2, Inject, signal, inject } from '@angular/core';
import { DOCUMENT } from '@angular/common';
import { NavigationEnd, Router, RouterModule } from '@angular/router';
import { Subscription, filter } from 'rxjs';
import { Sidebar } from '../sidebar/sidebar';
import { AuthService } from '../../services/auth/auth';

@Component({
  selector: 'app-analyst-layout',
  standalone: true,
  changeDetection: ChangeDetectionStrategy.OnPush,
  encapsulation: ViewEncapsulation.None,
  imports: [RouterModule, Sidebar],
  templateUrl: './analyst-layout.html',
  styleUrl: './analyst-layout.css',
})
export class AnalystLayout implements OnInit, OnDestroy {
  /** The sidebar on small screens (it is always shown from 1024px). */
  navOpen = signal(false);
  private nav?: Subscription;
  private router = inject(Router);
  auth = inject(AuthService);
  /** The user may look at this page only. */
  viewOnly = signal(false);

  constructor(private renderer: Renderer2, @Inject(DOCUMENT) private document: Document) {}

  ngOnInit() {
    this.renderer.addClass(this.document.body, 'has-analyst-sidebar');
    this.nav = this.router.events.pipe(filter(e => e instanceof NavigationEnd)).subscribe(() => {
      this.navOpen.set(false);
      this.auth.refused.set('');
      this.viewOnly.set(this.auth.pageLevel(this.router.url) === 'view');
    });
    this.viewOnly.set(this.auth.pageLevel(this.router.url) === 'view');
  }

  ngOnDestroy() {
    this.renderer.removeClass(this.document.body, 'has-analyst-sidebar');
    this.nav?.unsubscribe();
  }
}
