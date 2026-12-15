import { Directive, ElementRef, inject, Input, OnInit } from '@angular/core';
import { Router } from '@angular/router';
import { AuthService } from './auth';
import { atLeast, Level } from './permissions';

/** Hides a button the user's level does not cover: `<button needsLevel="work">`. The level is the
 *  page's, or that of `levelOn` when the button does another page's work. The server refuses the
 *  change all the same. */
@Directive({ selector: '[needsLevel]', standalone: true })
export class NeedsLevel implements OnInit {
  private el = inject<ElementRef<HTMLElement>>(ElementRef).nativeElement;
  private auth = inject(AuthService);
  private router = inject(Router);

  @Input({ required: true }) needsLevel!: Level;
  @Input() levelOn = '';

  ngOnInit() {
    const have = this.levelOn ? this.auth.level(this.levelOn) : this.auth.pageLevel(this.router.url);
    if (!atLeast(have, this.needsLevel)) this.el.style.setProperty('display', 'none', 'important');
  }
}
