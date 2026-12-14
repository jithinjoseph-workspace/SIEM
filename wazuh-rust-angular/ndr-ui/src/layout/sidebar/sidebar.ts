import { Component, OnDestroy, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { NavigationEnd, Router, RouterModule } from '@angular/router';
import { filter, Subscription } from 'rxjs';
import { ChevronDown, LucideAngularModule } from 'lucide-angular';
import { AuthService } from '../../services/auth/auth';
import { menuGroups, Page, PAGES } from '../../app/pages';

interface NavGroup {
  section: string;
  collapsed: boolean;
  items: Page[];
  /** The product heading, above the product's first group when the client has more than one. */
  product?: string;
}

@Component({
  selector: 'app-sidebar',
  standalone: true,
  imports: [CommonModule, RouterModule, LucideAngularModule],
  templateUrl: './sidebar.html',
  styleUrl: './sidebar.css',
})
export class Sidebar implements OnInit, OnDestroy {
  navGroups: NavGroup[] = [];
  ChevronDownIcon = ChevronDown;
  private navigationSub?: Subscription;

  constructor(private auth: AuthService, private router: Router) {}

  ngOnInit() {
    this.buildNavigation();
  }

  trackGroup(index: number, group: NavGroup) {
    return group.section;
  }

  trackItem(index: number, item: Page) {
    return item.route;
  }

  ngOnDestroy() { this.navigationSub?.unsubscribe(); }

  toggleGroup(group: NavGroup) { group.collapsed = !group.collapsed; }

  isActive(item: Page): boolean {
    return this.router.isActive(item.route, { paths: 'exact', queryParams: 'ignored', fragment: 'ignored', matrixParams: 'ignored' });
  }

  private buildNavigation() {
    // Preserve collapsed state across navigation rebuilds
    const collapsed = new Map<string, boolean>();
    this.navGroups.forEach(g => collapsed.set(g.section, g.collapsed));
 
    const defaultClient = this.auth.getUser()?.tenant_id === 'default';
    // admins have every permission, but the client admin pages are in their own layout
    const groups = menuGroups(PAGES.filter(p => !p.route.startsWith('/tenant-admin')
      && (defaultClient || !p.defaultClientOnly) && this.auth.mayOpen(p)));
    const products = new Set(groups.map(g => g.product).filter(Boolean));
    const headed = new Set<string>();
    // section names are unique (they key the collapse state)
    this.navGroups = groups.map(g => {
      const heading = products.size > 1 && g.product && !headed.has(g.product);
      headed.add(g.product);
      return { section: g.section, collapsed: false, items: g.pages, product: heading ? g.product : undefined };
    });

    // Restore any previously collapsed groups so navigation doesn't reset them
    this.navGroups.forEach(g => {
      if (collapsed.has(g.section)) g.collapsed = collapsed.get(g.section)!;
    });
  }
}
