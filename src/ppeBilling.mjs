import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const DEFAULT_PPE_PATH = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '.actor', 'pay_per_event.json');

export function loadPpeConfig(configPath = DEFAULT_PPE_PATH) {
  const raw = JSON.parse(fs.readFileSync(configPath, 'utf8'));
  return raw.events || {};
}

export async function resolveApifySdk(explicitSdk = undefined) {
  if (explicitSdk) return explicitSdk;
  if (process.env.APIFY_IS_AT_HOME !== '1' && !process.env.APIFY_TOKEN) {
    return null;
  }
  try {
    const mod = await import('apify');
    return mod?.Actor || null;
  } catch {
    return null;
  }
}

export function createPpeBilling({ actorSdk = null, pricingEvents = loadPpeConfig() } = {}) {
  const ledger = [];
  let totalUsd = 0;
  let limitReached = false;

  return {
    async charge(eventName, count = 1) {
      if (limitReached) {
        return { eventName, count: 0, eventChargeLimitReached: true };
      }
      const meta = pricingEvents[eventName];
      const unitUsd = meta ? Number(meta.eventPriceUsd || 0) : 0;
      let res = { eventChargeLimitReached: false };

      if (actorSdk && typeof actorSdk.charge === 'function') {
        res = (await actorSdk.charge({ eventName, count })) || { eventChargeLimitReached: false };
      }

      if (res.eventChargeLimitReached) {
        limitReached = true;
      }

      const billedCount = res.eventChargeLimitReached && res.chargedCount !== undefined ? Number(res.chargedCount) : count;
      const subtotalUsd = Math.round(unitUsd * billedCount * 1e6) / 1e6;
      totalUsd = Math.round((totalUsd + subtotalUsd) * 1e6) / 1e6;
      ledger.push({ eventName, count: billedCount, unitPriceUsd: unitUsd, subtotalUsd, eventChargeLimitReached: Boolean(res.eventChargeLimitReached) });
      return { eventName, count: billedCount, subtotalUsd, eventChargeLimitReached: Boolean(res.eventChargeLimitReached) };
    },
    getSummary() {
      return {
        pricingModel: 'PAY_PER_EVENT',
        currency: 'USD',
        totalEstimatedUsd: totalUsd,
        haltedByChargeLimit: limitReached,
        events: ledger,
      };
    },
    isLimitReached() {
      return limitReached;
    },
  };
}
