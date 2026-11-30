/* Rate limiting */
  app.set('trust proxy', config.get<number>('server.trustedProxyHops'))
  app.use('/rest/user/reset-password', rateLimit({
    windowMs: 5 * 60 * 1000,
    max: 100,
    keyGenerator ({ ip }) { return ip }
  }), rateLimit({
    windowMs: 5 * 60 * 1000,
    max: 100,
    legacyHeaders: false,
    keyGenerator ({ body }) { return typeof body?.email === 'string' ? crypto.createHash('sha256').update(body.email).digest('hex') : '' }
  }))