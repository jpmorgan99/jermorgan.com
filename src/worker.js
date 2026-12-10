import {daily,easternKey} from '../divvy-core.js';

/* Static files are served straight from the repo; this Worker only sees requests
   that don't match a file, such as /api/divvy/today. */
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === '/api/divvy/today') {
      if (request.method !== 'GET' && request.method !== 'HEAD') return new Response('Method not allowed', {status: 405});
      const body = daily(easternKey(new Date()));
      body.timeZone = 'America/New_York';
      return new Response(JSON.stringify(body), {
        headers: {'content-type': 'application/json; charset=utf-8',
                  /* short cache so the new puzzle shows up within a minute of midnight */
                  'cache-control': 'public, max-age=60'}
      });
    }
    return env.ASSETS.fetch(request);
  }
};
