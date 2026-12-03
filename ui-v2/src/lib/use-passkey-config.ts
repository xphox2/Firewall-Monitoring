import { useQuery } from '@tanstack/react-query';
import { apiFetch } from './api';
import { passkeyAvailability, type PasskeyConfig } from './passkey-config';

/**
 * The passkey config as a React Query hook, for the signed-in console.
 *
 * Kept out of `passkey-config.ts` so the sign-in page, which imports that
 * module's plain functions, does not pull in the query library: the page
 * has no query client and fetches the config once with its own deadline
 * (`fetchPasskeyLoginConfig`).
 */
export function usePasskeyConfig() {
  const query = useQuery({
    queryKey: ['passkey-config'],
    queryFn: () => apiFetch<PasskeyConfig>('/api/auth/passkey/config'),
    staleTime: 5 * 60_000,
  });
  return {
    config: query.data,
    availability: passkeyAvailability(query.data, query.isError),
  };
}
