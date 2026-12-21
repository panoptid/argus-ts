import assert from 'node:assert/strict';
import test from 'node:test';
import { ArgusError, Reasons } from '../src/index.js';
import { ALLOW_BODY, createFixture, jsonReply, TEST_API_KEY, TEST_IP } from './helpers.js';

test('netIntel fetches and parses full response with Authorization header', async () => {
  const f = await createFixture(
    jsonReply(
      200,
      JSON.stringify({
        ip: TEST_IP,
        geo: { country_iso: 'DE', city: 'Falkenstein', latitude: 50.47, longitude: 0 },
        network: { asn: 64500, organization: 'Example Networks', registered_country: 'DE' },
        net_type: {
          kind: 'hosting',
          is_tor: true,
          is_cloud: true,
          cloud_provider: 'example',
          peering_type: 'NSP',
        },
        degraded_signals: ['geo_stale'],
      }),
    ),
  );

  try {
    const intel = await f.client.netIntel(` ${TEST_IP} `);
    assert.deepEqual(intel, {
      ip: TEST_IP,
      geo: { countryIso: 'DE', city: 'Falkenstein', latitude: 50.47, longitude: 0 },
      network: { asn: 64500, organization: 'Example Networks', registeredCountry: 'DE' },
      netType: {
        kind: 'hosting',
        isTor: true,
        isCloud: true,
        cloudProvider: 'example',
        peeringType: 'NSP',
      },
      degradedSignals: ['geo_stale'],
    });
    const req = f.server.last();
    assert.equal(req.method, 'GET');
    assert.equal(req.url, `/v1/netintel/${TEST_IP}`);
    assert.equal(req.headers.authorization, `Bearer ${TEST_API_KEY}`);
    assert.equal(req.body, '');
  } finally {
    await f.close();
  }
});

test('netIntel and lookup place canonical IPv6 verbatim in path and reject invalid IPs', async () => {
  const f = await createFixture(jsonReply(200, JSON.stringify({ ip: '2001:db8::1', degraded_signals: [] })));
  try {
    await f.client.netIntel('2001:DB8::1');
    assert.equal(f.server.last().url, '/v1/netintel/2001:db8::1');

    await f.client.lookup('2001:DB8::1');
    assert.equal(f.server.last().url, '/lookup/2001:db8::1');

    const beforeInvalid = f.server.count;
    for (const bad of ['', '203.0.113.42:80', 'fe80::1%eth0', '../../admin', '203.0.113.42?x=1', '[2001:db8::1]', 'example.com']) {
      await assert.rejects(
        () => f.client.netIntel(bad),
        (err: unknown) => err instanceof ArgusError && err.code === 'INVALID_IP',
        `netIntel(${bad})`,
      );
      await assert.rejects(
        () => f.client.lookup(bad),
        (err: unknown) => err instanceof ArgusError && err.code === 'INVALID_IP',
        `lookup(${bad})`,
      );
    }
    assert.equal(f.server.count, beforeInvalid);
  } finally {
    await f.close();
  }
});

test('lookup sends locale & extended query params, omits Authorization, and NEVER consults or opens any breaker', async () => {
  const f = await createFixture(
    jsonReply(
      200,
      JSON.stringify({
        ip: '198.51.100.10',
        country: { iso_code: 'DE', name: 'Deutschland' },
        continent: { code: 'EU', name: 'Europa' },
        city: { name: 'Berlin' },
        subdivisions: [{ iso_code: 'BE', name: 'Land Berlin' }],
        postal: { code: '10115' },
        location: { latitude: 52.5, longitude: 13.4, accuracy_radius_km: 20, time_zone: 'Europe/Berlin' },
        network: { asn: 64500, as_name: 'EXAMPLE', as_country: 'DE', routed: true },
        extended: { geoname_id: 1 },
      }),
    ),
    { breakerFailureThreshold: 1 },
  );

  try {
    const res = await f.client.lookup('198.51.100.10', { locale: 'pt-BR&x=1', extended: true });
    assert.equal(res.ip, '198.51.100.10');
    assert.deepEqual(res.country, { isoCode: 'DE', name: 'Deutschland' });
    assert.deepEqual(res.network, { asn: 64500, asName: 'EXAMPLE', asCountry: 'DE', routed: true });
    assert.deepEqual(res.extended, { geoname_id: 1 });

    const req = f.server.last();
    assert.equal(req.url, '/lookup/198.51.100.10?extended=1&locale=pt-BR%26x%3D1');
    assert.equal(req.headers.authorization, undefined);

    // 404 throws ArgusError with code NOT_FOUND.
    f.server.respond(jsonReply(404, '{"title":"Not Found","status":404}'));
    await assert.rejects(
      () => f.client.lookup(TEST_IP),
      (err: unknown) => err instanceof ArgusError && err.code === 'NOT_FOUND' && err.statusCode === 404,
    );

    // Repeated 503/429/401 on lookup NEVER opens evaluate or netintel breakers.
    for (const status of [503, 429, 401]) {
      f.server.respond(jsonReply(status, ''));
      await assert.rejects(() => f.client.lookup(TEST_IP), ArgusError);
    }
    f.server.respond(jsonReply(200, ALLOW_BODY));
    assert.equal((await f.client.evaluateOtpSend({ ip: TEST_IP })).failOpen, false);

    // Conversely, an open evaluate/netintel breaker NEVER blocks lookup().
    f.server.respond(jsonReply(503, ''));
    await f.client.evaluateOtpSend({ ip: TEST_IP });
    assert.equal((await f.client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, Reasons.BreakerOpen);
    await assert.rejects(() => f.client.netIntel(TEST_IP), ArgusError);
    await assert.rejects(
      () => f.client.netIntel(TEST_IP),
      (err: unknown) => err instanceof ArgusError && err.reason === Reasons.BreakerOpen,
    );

    f.server.respond(jsonReply(200, JSON.stringify({ ip: TEST_IP })));
    const okLookup = await f.client.lookup(TEST_IP);
    assert.equal(okLookup.ip, TEST_IP);
  } finally {
    await f.close();
  }
});
