/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import path from 'node:path'
import semver from 'semver'
import chai from 'chai'

const expect = chai.expect
const packageJson = JSON.parse(fs.readFileSync('package.json', 'utf8'))
const declared = { ...packageJson.devDependencies, ...packageJson.dependencies }

function installedVersions (name: string): string[] {
  const versions: string[] = []
  const walk = (dir: string, depth: number) => {
    const manifest = path.join(dir, 'node_modules', name, 'package.json')
    if (fs.existsSync(manifest)) versions.push(JSON.parse(fs.readFileSync(manifest, 'utf8')).version)
    if (depth > 6) return
    const modules = path.join(dir, 'node_modules')
    if (!fs.existsSync(modules)) return
    for (const entry of fs.readdirSync(modules)) {
      const entries = entry.startsWith('@') ? fs.readdirSync(path.join(modules, entry)).map(e => path.join(entry, e)) : [entry]
      for (const pkg of entries) {
        if (fs.existsSync(path.join(modules, pkg, 'node_modules'))) walk(path.join(modules, pkg), depth + 1)
      }
    }
  }
  walk('.', 0)
  return versions
}

describe('dependency manifest', () => {
  const minimumDeclared: Record<string, string> = {
    'express-jwt': '8.0.0',
    jsonwebtoken: '9.0.3',
    'sanitize-html': '2.18.2',
    'socket.io': '4.8.4',
    'socket.io-client': '4.8.4',
    multer: '2.0.1',
    unzipper: '0.12.5',
    zod: '4.6.6'
  }
  for (const [name, minimum] of Object.entries(minimumDeclared)) {
    it(`declares ${name} at ${minimum} or later`, () => {
      expect(declared[name], `${name} is not declared`).to.be.a('string')
      expect(semver.gte(semver.minVersion(declared[name])!, minimum), `${name}@${declared[name]}`).to.equal(true)
    })
  }

  it('does not depend on the unmaintained download@8 (got@8, decompress@4)', () => {
    expect(declared.download === undefined || declared.download.startsWith('npm:@xhmikosr/downloader@')).to.equal(true)
  })

  const minimumInstalled: Record<string, string> = {
    'express-jwt': '8.0.0',
    jsonwebtoken: '9.0.3',
    jws: '3.2.3',
    moment: '2.19.3',
    'sanitize-html': '2.18.0',
    'socket.io': '4.6.2',
    'socket.io-parser': '4.2.7',
    'engine.io': '6.6.13',
    ws: '8.23.0',
    multer: '2.0.1',
    unzipper: '0.12.5',
    zod: '4.6.6',
    qs: '6.16.1',
    tar: '8.0.2',
    got: '11.8.5',
    'http-cache-semantics': '4.3.0',
    'decode-uri-component': '0.5.1'
  }
  for (const [name, minimum] of Object.entries(minimumInstalled)) {
    it(`installs no copy of ${name} older than ${minimum}`, () => {
      const outdated = installedVersions(name).filter(version => semver.lt(version, minimum))
      expect(outdated, `${name} versions installed`).to.deep.equal([])
    })
  }

  it('does not install decompress@4', () => {
    expect(installedVersions('decompress').filter(version => semver.major(version) <= 4)).to.deep.equal([])
  })

  it('waits at least 7 days before installing newly published packages', () => {
    const match = fs.readFileSync('.npmrc', 'utf8').match(/^\s*min-release-age\s*=\s*(\d+)\s*$/m)
    expect(match, 'min-release-age is not set in .npmrc').to.not.equal(null)
    expect(Number(match![1])).to.be.at.least(7)
  })
})
