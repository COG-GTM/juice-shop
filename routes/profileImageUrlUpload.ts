/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import dns from 'node:dns'
import net from 'node:net'
import http from 'node:http'
import https from 'node:https'
import { pipeline } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

// Separate lists per family: a mixed BlockList matches every IPv4 address against the ::ffff:0:0/96 subnet
const blockedIPv4 = new net.BlockList()
for (const [network, prefix] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4]] as const) {
  blockedIPv4.addSubnet(network, prefix, 'ipv4')
}
const blockedIPv6 = new net.BlockList()
for (const [network, prefix] of [['::', 96], ['::ffff:0:0', 96], ['64:ff9b::', 96], ['64:ff9b:1::', 48], ['100::', 64], ['2001::', 32], ['2001:db8::', 32], ['2002::', 16], ['fc00::', 7], ['fe80::', 10], ['fec0::', 10], ['ff00::', 8]] as const) {
  blockedIPv6.addSubnet(network, prefix, 'ipv6')
}

function assertPublicAddress (address: string) {
  const family = net.isIP(address)
  if (family === 0 || (family === 4 ? blockedIPv4.check(address, 'ipv4') : blockedIPv6.check(address, 'ipv6'))) {
    throw new Error(`image URL resolves to a non-public address: ${address}`)
  }
}

const publicOnlyLookup: net.LookupFunction = (hostname, options, callback) => {
  dns.lookup(hostname, { ...options, all: true }, (error, addresses) => {
    if (error) {
      callback(error, '', 0)
      return
    }
    try {
      addresses.forEach(({ address }) => { assertPublicAddress(address) })
    } catch (error) {
      callback(error as NodeJS.ErrnoException, '', 0)
      return
    }
    if (options.all) {
      (callback as unknown as (err: null, addresses: dns.LookupAddress[]) => void)(null, addresses)
    } else {
      callback(null, addresses[0].address, addresses[0].family)
    }
  })
}

async function fetchPublicImage (url: string) {
  const parsedUrl = new URL(url)
  if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
    throw new Error(`unsupported image URL protocol: ${parsedUrl.protocol}`)
  }
  const hostname = parsedUrl.hostname.replace(/^\[(.*)\]$/, '$1')
  if (net.isIP(hostname) !== 0) assertPublicAddress(hostname)

  const response = await new Promise<http.IncomingMessage>((resolve, reject) => {
    const request = (parsedUrl.protocol === 'https:' ? https : http).get(parsedUrl, { lookup: publicOnlyLookup, timeout: 10000 }, resolve)
    request.on('timeout', () => request.destroy(new Error('image URL request timed out')))
    request.on('error', reject)
    request.on('close', () => { reject(new Error('image URL connection closed without a response')) })
  })
  const encoding = response.headers['content-encoding']
  if (response.statusCode !== 200 || !response.headers['content-type']?.toLowerCase().startsWith('image/') || (encoding !== undefined && encoding !== 'identity')) {
    response.destroy()
    throw new Error('url returned a non-OK status code or a non-image response')
  }
  return response
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        try {
          const response = await fetchPublicImage(url)
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await pipeline(response, fileStream)
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
