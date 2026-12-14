/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import crypto from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { load } from 'js-yaml'
import chai from 'chai'
const expect = chai.expect

const root = path.resolve(__dirname, '../..')
const workflowDir = path.join(root, '.github/workflows')

interface Step { name?: string, uses?: string, run?: string, env?: Record<string, string>, with?: Record<string, unknown> }
interface Job { if?: string, permissions?: Record<string, string>, steps: Step[] }
interface Workflow { permissions?: Record<string, string>, jobs: Record<string, Job> }

const workflow = (file: string) => load(fs.readFileSync(path.join(workflowDir, file), 'utf8')) as Workflow
const firstJob = (file: string) => Object.values(workflow(file).jobs)[0]
const findStep = (job: Job, name: string) => {
  const step = job.steps.find(s => s.name === name)
  if (step == null) throw new Error(`Step "${name}" not found`)
  return step
}

const render = (text: string, context: Record<string, string>) =>
  text.replace(/\$\{\{\s*([^}]+?)\s*\}\}/g, (_match, expression: string) => context[expression] ?? '')

function runStep (step: Step, context: Record<string, string>, cwd: string) {
  const stepEnv = Object.fromEntries(Object.entries(step.env ?? {}).map(([key, value]) => [key, render(String(value), context)]))
  return spawnSync('bash', ['--noprofile', '--norc', '-eo', 'pipefail', '-c', render(step.run ?? '', context)], {
    cwd,
    env: { PATH: process.env.PATH, HOME: process.env.HOME, ...stepEnv },
    encoding: 'utf8'
  })
}

const describeOnLinux = process.platform === 'linux' ? describe : describe.skip
const describeOnLinuxWithJq = process.platform === 'linux' && spawnSync('jq', ['--version']).status === 0 ? describe : describe.skip

const tempDirs: string[] = []
const makeTempDir = () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'juice-shop-ci-'))
  tempDirs.push(dir)
  return dir
}

function git (cwd: string, ...args: string[]) {
  const result = spawnSync('git', ['-c', 'user.name=Test', '-c', 'user.email=test@juice-sh.op', '-c', 'commit.gpgsign=false', ...args], { cwd, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(result.stderr)
}

function prepareChallengeWorkspace (linkChallengesToSecret = false) {
  const workspace = makeTempDir()
  fs.mkdirSync(path.join(workspace, '_data'))
  fs.writeFileSync(path.join(workspace, 'secret.txt'), 'extraheader = AUTHORIZATION: basic c2VjcmV0')
  const source = path.join(workspace, 'juice-shop')
  fs.mkdirSync(path.join(source, 'data/static/codefixes'), { recursive: true })
  fs.writeFileSync(path.join(source, 'data/static/codefixes/scoreBoardChallenge.info.yml'), 'fixes: []\n')
  const challenges = path.join(source, 'data/static/challenges.yml')
  if (linkChallengesToSecret) {
    fs.symlinkSync('../../../secret.txt', challenges)
  } else {
    fs.writeFileSync(challenges, '- name: Score Board\n')
  }
  git(source, 'init', '-q')
  git(source, 'add', '.')
  git(source, 'commit', '-q', '-m', 'test')
  return workspace
}

after(() => {
  for (const dir of tempDirs) fs.rmSync(dir, { recursive: true, force: true })
})

describe('buildPipelineSecurity', () => {
  describe('third-party GitHub Actions', () => {
    for (const file of ['ci.yml', 'image_actions.yml', 'rebase.yml', 'update-challenges-www.yml', 'update-challenges-www-legacy.yml', 'update-news-www.yml', 'update-news-www-legacy.yml']) {
      it(`are pinned to a full commit SHA in ${file}`, () => {
        const refs = Object.values(workflow(file).jobs).flatMap(job => job.steps).map(step => step.uses).filter((uses): uses is string => uses !== undefined)
        for (const uses of refs) {
          expect(uses, uses).to.match(/@[0-9a-f]{40}$/)
        }
      })
    }
  })

  describe('rebase.yml', () => {
    it('only lets repository owners, members and collaborators trigger the rebase job', () => {
      const job = workflow('rebase.yml').jobs.rebase
      expect(job.if).to.match(/contains\(fromJSON\('\["OWNER","MEMBER","COLLABORATOR"\]'\), github\.event\.comment\.author_association\)/)
      expect(job.if).to.contain("startsWith(github.event.comment.body, '/rebase')")
      expect(job.permissions).to.deep.equal({ contents: 'write', 'pull-requests': 'read' })
    })

    describeOnLinux('commenter permission check', () => {
      const job = workflow('rebase.yml').jobs.rebase
      const runPermissionCheck = (permission: string) => {
        const bin = makeTempDir()
        fs.writeFileSync(path.join(bin, 'gh'), `#!/bin/sh\necho ${permission}\n`, { mode: 0o755 })
        const step = findStep(job, 'Check commenter has write access')
        return spawnSync('bash', ['--noprofile', '--norc', '-eo', 'pipefail', '-c', step.run ?? ''], {
          env: { PATH: `${bin}:${process.env.PATH}`, GITHUB_REPOSITORY: 'juice-shop/juice-shop', COMMENTER: 'someone' },
          encoding: 'utf8'
        })
      }

      it('runs before the rebase action', () => {
        const names = job.steps.map(step => step.name ?? step.uses)
        expect(names.indexOf('Check commenter has write access')).to.be.lessThan(names.indexOf('Automatic Rebase'))
      })

      for (const permission of ['read', 'none']) {
        it(`stops commenters with ${permission} access`, () => {
          expect(runPermissionCheck(permission).status).to.not.equal(0)
        })
      }

      for (const permission of ['admin', 'maintain', 'write']) {
        it(`lets commenters with ${permission} access rebase`, () => {
          expect(runPermissionCheck(permission).status).to.equal(0)
        })
      }
    })
  })

  describe('ci.yml', () => {
    const ci = workflow('ci.yml')

    it('grants the workflow token read-only repository access by default', () => {
      expect(ci.permissions).to.deep.equal({ contents: 'read' })
    })

    it('lets the end-to-end job read workflow run metadata for Cypress recording', () => {
      expect(ci.jobs['e2e-test'].permissions).to.deep.equal({ actions: 'read', contents: 'read' })
    })

    it('never pipes a downloaded script into a shell', () => {
      for (const step of Object.values(ci.jobs).flatMap(job => job.steps)) {
        expect(step.run ?? '', step.name).not.to.match(/(curl|wget)[^\n|]*\|\s*(sudo\s+)?(ba)?sh/)
      }
    })

    it('verifies the Heroku CLI download against a pinned SHA-256 and does not keep git credentials', () => {
      const install = findStep(ci.jobs.heroku, 'Install Heroku CLI')
      expect(install.env?.HEROKU_CLI_SHA256).to.match(/^[0-9a-f]{64}$/)
      expect(install.run).to.contain('sha256sum -c')
      expect(findStep(ci.jobs.heroku, 'Check out Git repository').with).to.deep.include({ 'persist-credentials': false })
    })
  })

  for (const file of ['update-challenges-www.yml', 'update-challenges-www-legacy.yml']) {
    describeOnLinuxWithJq(file, () => {
      const job = firstJob(file)
      const runChallengeSteps = (workspace: string, refName: string) => [
        runStep(findStep(job, 'Update challenges.yml'), { 'github.ref_name': refName }, workspace),
        runStep(findStep(job, 'Update snippets'), { 'github.ref_name': refName }, workspace)
      ]

      it('only runs for the master and develop branches', () => {
        expect(job.if).to.contain("github.ref == 'refs/heads/master'")
        expect(job.if).to.contain("github.ref == 'refs/heads/develop'")
      })

      it('does not execute shell code from the branch name', () => {
        const workspace = prepareChallengeWorkspace()
        runChallengeSteps(workspace, 'develop$(touch pwned)')
        expect(fs.existsSync(path.join(workspace, 'pwned'))).to.equal(false)
      })

      it('does not publish the target of a symlinked challenges.yml', () => {
        const workspace = prepareChallengeWorkspace(true)
        runChallengeSteps(workspace, 'develop')
        const published = path.join(workspace, '_data/challenges_dev.yml')
        const content = fs.existsSync(published) ? fs.readFileSync(published, 'utf8') : ''
        expect(content).not.to.contain('AUTHORIZATION')
      })

      it('still publishes challenges and snippets of the master branch', () => {
        const workspace = prepareChallengeWorkspace()
        const results = runChallengeSteps(workspace, 'master')
        expect(results.map(result => result.status)).to.deep.equal([0, 0])
        expect(fs.readFileSync(path.join(workspace, '_data/challenges.yml'), 'utf8')).to.equal('- name: Score Board\n')
        expect(JSON.parse(fs.readFileSync(path.join(workspace, '_data/snippets.json'), 'utf8'))).to.deep.equal({ challenges: ['scoreBoardChallenge'] })
      })
    })
  }

  for (const file of ['update-news-www.yml', 'update-news-www-legacy.yml']) {
    describeOnLinux(file, () => {
      const job = firstJob(file)
      const runNewsStep = (tagName: string) => {
        const workspace = makeTempDir()
        fs.writeFileSync(path.join(workspace, 'tab_news.md'), '<!-- next:juice-shop -->\n')
        const result = runStep(findStep(job, 'Update tab_news.md'), {
          'github.event.release.tag_name': tagName,
          'github.event.release.published_at': '2026-01-01T00:00:00Z'
        }, workspace)
        return { workspace, result, news: fs.readFileSync(path.join(workspace, 'tab_news.md'), 'utf8') }
      }

      it('only runs in the upstream repository', () => {
        expect(job.if).to.equal("github.repository == 'juice-shop/juice-shop'")
      })

      it('does not execute shell code from the release tag name', () => {
        const { workspace, news } = runNewsStep("v1.0.0'$(touch pwned)'")
        expect(fs.existsSync(path.join(workspace, 'pwned'))).to.equal(false)
        expect(news).to.equal('<!-- next:juice-shop -->\n')
      })

      it('still adds a release entry for a regular tag', () => {
        const { result, news } = runNewsStep('v20.1.0')
        expect(result.status).to.equal(0)
        expect(news).to.equal('<!-- next:juice-shop -->\n* 2026-01-01T00:00:00Z: juice-shop [`v20.1.0`](https://github.com/juice-shop/juice-shop/releases/tag/v20.1.0)\n')
      })

      it('adds a release entry for a tag with prerelease and build metadata', () => {
        const { result, news } = runNewsStep('v20.1.0-rc-1+build.5')
        expect(result.status).to.equal(0)
        expect(news).to.contain('[`v20.1.0-rc-1+build.5`](https://github.com/juice-shop/juice-shop/releases/tag/v20.1.0-rc-1+build.5)')
      })
    })
  }

  describe('Dockerfile', () => {
    it('marks the runtime image as a container independent of the container runtime', () => {
      const dockerfile = fs.readFileSync(path.join(root, 'Dockerfile'), 'utf8')
      const runtimeStage = dockerfile.slice(dockerfile.lastIndexOf('\nFROM '))
      expect(runtimeStage).to.match(/^COPY\s+--from=installer\s+\S+\s+\/\.dockerenv\s*$/m)
    })
  })

  describe('Gruntfile.js', () => {
    let cwd: string

    beforeEach(() => { cwd = process.cwd() })
    afterEach(() => { process.chdir(cwd) })

    it('writes SHA-256 checksums for release artifacts', () => {
      const tasks: Record<string, () => void> = {}
      const log = { write: () => log, writeln: () => log, ok: () => log, verbose: undefined as unknown }
      log.verbose = log
      const grunt = {
        option: () => undefined,
        initConfig: () => undefined,
        loadNpmTasks: () => undefined,
        registerTask: (name: string, _description: unknown, task?: () => void) => { if (task) tasks[name] = task },
        file: { readJSON: () => ({}), write: (file: string, content: string) => { fs.writeFileSync(file, content) } },
        log
      }
      require(path.join(root, 'Gruntfile.js'))(grunt)

      const workspace = makeTempDir()
      fs.mkdirSync(path.join(workspace, 'dist'))
      fs.writeFileSync(path.join(workspace, 'dist/juice-shop-20.0.0.zip'), 'release')
      process.chdir(workspace)
      tasks.checksum()

      const expected = crypto.createHash('sha256').update('release').digest('hex')
      expect(fs.readdirSync('dist').sort()).to.deep.equal(['juice-shop-20.0.0.zip', 'juice-shop-20.0.0.zip.sha256'])
      expect(fs.readFileSync('dist/juice-shop-20.0.0.zip.sha256', 'utf8')).to.equal(`${expected}  juice-shop-20.0.0.zip\n`)
    })
  })
})
