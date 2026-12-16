import { describe, expect, it } from 'vitest';
import { outcomeText } from './siem.service';

describe('outcomeText', () => {
  it('shows ✓ only for what was done or sent', () => {
    expect(outcomeText({ status: 'success', message: 'Ended a.exe (7)' }, 'x')).toBe('✓ Ended a.exe (7)');
    expect(outcomeText({ status: 'sent' }, 'yara_scan sent')).toBe('✓ yara_scan sent');
    expect(outcomeText({ status: 'failed', message: 'Not ended: lsass.exe' }, 'x')).toBe('✗ Failed: Not ended: lsass.exe');
    expect(outcomeText({ status: 'gone', message: 'a.exe (7) had already closed' }, 'x')).not.toContain('✓');
    expect(outcomeText({ status: 'no_answer', message: 'not answered yet' }, 'x')).not.toContain('✓');
  });
});
