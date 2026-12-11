import { TestBed } from '@angular/core/testing';

import { ArkimeService } from './arkime';

describe('ArkimeService', () => {
  let service: ArkimeService;

  beforeEach(() => {
    TestBed.configureTestingModule({});
    service = TestBed.inject(ArkimeService);
  });

  it('should be created', () => {
    expect(service).toBeTruthy();
  });
});
