import { describe, expect, it } from 'vitest';
import {
  defaultRestoreName,
  errorMessage,
  errorStatus,
  isNameInUseConflict,
  parseRetiredNameClash,
} from './device-name-clash';

function apiError(status: number, message: string, details?: unknown) {
  return { name: 'ApiError', message, status, details } as unknown as Error;
}

describe('parseRetiredNameClash', () => {
  it('reads the retired device the server named', () => {
    const err = apiError(409, 'a retired device with this name exists', {
      success: false,
      error: 'a retired device with this name exists',
      retired_device_id: 42,
      retired_at: '2026-10-01T00:00:00Z',
      retired_count: 2,
    });
    expect(parseRetiredNameClash(err)).toEqual({
      retiredDeviceId: 42,
      retiredAt: '2026-10-01T00:00:00Z',
      retiredCount: 2,
    });
  });

  it('is null for the ACTIVE-name clash, which carries no retired id', () => {
    const err = apiError(409, 'device name already in use', {
      success: false,
      error: 'device name already in use',
    });
    expect(parseRetiredNameClash(err)).toBeNull();
  });

  it('is null for any other status', () => {
    const err = apiError(500, 'boom', { retired_device_id: 1 });
    expect(parseRetiredNameClash(err)).toBeNull();
  });

  it('is null for an error with no body', () => {
    expect(parseRetiredNameClash(apiError(409, 'conflict'))).toBeNull();
  });
});

describe('isNameInUseConflict', () => {
  it('is true for the restore conflict the server raises on a taken name', () => {
    expect(isNameInUseConflict(apiError(409, 'device name already in use'))).toBe(true);
  });

  it('is false for the other restore conflicts', () => {
    expect(isNameInUseConflict(apiError(409, 'device is not retired'))).toBe(false);
    expect(isNameInUseConflict(apiError(409, 'a purge job is running for this device'))).toBe(false);
  });

  it('is false for another status', () => {
    expect(isNameInUseConflict(apiError(400, 'device name already in use'))).toBe(false);
  });
});

describe('errorStatus / errorMessage', () => {
  it('reads the status and the message of an error', () => {
    const err = apiError(409, 'device name already in use');
    expect(errorStatus(err)).toBe(409);
    expect(errorMessage(err)).toBe('device name already in use');
  });

  it('are safe on a non-error value', () => {
    expect(errorStatus('nope')).toBe(0);
    expect(errorMessage('nope')).toBe('');
  });
});

describe('defaultRestoreName', () => {
  it('offers the old name with an -old suffix', () => {
    expect(defaultRestoreName('fw-dc1-edge01')).toBe('fw-dc1-edge01-old');
    expect(defaultRestoreName(null)).toBe('device-old');
  });
});
