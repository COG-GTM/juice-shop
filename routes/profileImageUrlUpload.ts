/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs/promises'
import dns from 'node:dns'
import net from 'node:net'
import http from 'node:http'
import https from 'node:https'
import { type Request, type Response, type NextFunction } from 'express'
import fileType from 'file-type'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

const MAX_IMAGE_BYTES = 1024 * 1024
const MAX_REDIRECTS = 3
const FETCH_TIMEOUT_MS = 10000
const allowedImageExtensions = ['jpg', 'png', 'gif', 'webp']

const nonPublicIPv4 = new net.BlockList()
const nonPublicIPv6 = new net.BlockList()
for (const [network, prefix] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['168.63.129.16', 32], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16],
  ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4]
] as const) {
  nonPublicIPv4.addSubnet(network, prefix, 'ipv4')
}
for (const [network, prefix] of [
  ['::', 96], ['::ffff:0:0', 96], ['64:ff9b::', 96], ['64:ff9b:1::', 48], ['100::', 64], ['2001::', 23],
  ['2001:db8::', 32], ['2002::', 16], ['fc00::', 7], ['fe80::', 10], ['fec0::', 10], ['ff00::', 8]
] as const) {
  nonPublicIPv6.addSubnet(network, prefix, 'ipv6')
}

// Dedicated agents so environment proxy settings cannot route around publicAddressLookup
const directHttpAgent = new http.Agent()
const directHttpsAgent = new https.Agent()

export function isPublicAddress (address: string): boolean {
  const family = net.isIP(address)
  if (family === 4) return !nonPublicIPv4.check(address, 'ipv4')
  if (family === 6) return !nonPublicIPv6.check(address, 'ipv6')
  return false
}

const publicAddressLookup = (hostname: string, options: dns.LookupOptions, callback: (err: NodeJS.ErrnoException | null, address: string | dns.LookupAddress[], family?: number) => void) => {
  dns.lookup(hostname, { ...options, all: true }, (err, addresses) => {
    if (err) {
      callback(err, '')
      return
    }
    if (addresses.length === 0 || addresses.some(({ address }) => !isPublicAddress(address))) {
      callback(new Error(`Blocked request to non-public address of ${hostname}`), '')
      return
    }
    if (options.all) {
      callback(null, addresses)
    } else {
      callback(null, addresses[0].address, addresses[0].family)
    }
  })
}

export async function fetchPublicImage (imageUrl: string, redirectsLeft = MAX_REDIRECTS, deadline = Date.now() + FETCH_TIMEOUT_MS): Promise<Buffer> {
  const url = new URL(imageUrl)
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error(`Blocked request with unsupported protocol ${url.protocol}`)
  }
  const host = url.hostname.replace(/^\[(.*)\]$/, '$1')
  if (net.isIP(host) !== 0 && !isPublicAddress(host)) {
    throw new Error(`Blocked request to non-public address ${host}`)
  }
  const timeLeft = deadline - Date.now()
  if (timeLeft <= 0) {
    throw new Error('image request timed out')
  }

  return await new Promise<Buffer>((resolve, reject) => {
    let responded = false
    const [client, agent] = url.protocol === 'https:' ? [https, directHttpsAgent] : [http, directHttpAgent]
    const request = client.get(url, { agent, lookup: publicAddressLookup, headers: { Accept: 'image/*' } }, (response) => {
      responded = true
      const status = response.statusCode ?? 0
      if (status >= 300 && status < 400 && response.headers.location) {
        response.destroy()
        if (redirectsLeft <= 0) {
          reject(new Error('Too many redirects'))
          return
        }
        let location: string
        try {
          location = new URL(response.headers.location, url).href
        } catch (error) {
          reject(error)
          return
        }
        fetchPublicImage(location, redirectsLeft - 1, deadline).then(resolve, reject)
        return
      }
      if (status < 200 || status >= 300) {
        response.destroy()
        reject(new Error(`url returned status code ${status}`))
        return
      }
      if (!/^image\//i.test(response.headers['content-type'] ?? '')) {
        response.destroy()
        reject(new Error('url did not return an image content type'))
        return
      }
      if (Number(response.headers['content-length']) > MAX_IMAGE_BYTES) {
        response.destroy()
        reject(new Error('image exceeds maximum size'))
        return
      }
      const chunks: Buffer[] = []
      let size = 0
      response.on('data', (chunk: Buffer) => {
        size += chunk.length
        if (size > MAX_IMAGE_BYTES) {
          response.destroy()
          reject(new Error('image exceeds maximum size'))
          return
        }
        chunks.push(chunk)
      })
      response.on('end', () => { resolve(Buffer.concat(chunks)) })
      response.on('error', reject)
      response.on('close', () => { reject(new Error('image response closed before completion')) })
    })
    const timer = setTimeout(() => { request.destroy(new Error('image request timed out')) }, timeLeft)
    request.on('upgrade', (response, socket) => {
      responded = true
      socket.destroy()
      reject(new Error('url attempted a protocol upgrade'))
    })
    request.on('close', () => {
      clearTimeout(timer)
      if (!responded) reject(new Error('image request closed without a response'))
    })
    request.on('error', reject)
  })
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser?.data?.id === undefined) {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
      let image: Buffer | undefined
      let ext: string | undefined
      try {
        image = await fetchPublicImage(String(req.body.imageUrl))
        ext = (await fileType.fromBuffer(image))?.ext
        if (ext === undefined || !allowedImageExtensions.includes(ext)) {
          throw new Error('url did not return a supported image format')
        }
      } catch (error) {
        logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}`)
        image = undefined
      }
      if (image !== undefined) {
        try {
          const imagePath = `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`
          await fs.writeFile(`frontend/dist/frontend${imagePath}`, image)
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: imagePath })
        } catch (error) {
          next(error)
          return
        }
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
