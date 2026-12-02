import fs from 'node:fs'
import chai from 'chai'
import sinon from 'sinon'
import sinonChai from 'sinon-chai'
import { checkVulnLines, getVerdict } from '../../routes/vulnCodeSnippet'
import * as accuracy from '../../lib/accuracy'
import { loadCodingChallengeInfo } from '../../lib/codingChallengeInfo'
const expect = chai.expect
chai.use(sinonChai)

describe('vulnCodeSnippet', () => {
  it('should assert single correctly selected vuln line as correct', () => {
    expect(getVerdict([1], [], [1])).to.equal(true)
  })

  it('should assert multiple correctly selected vuln lines as correct in any order', () => {
    expect(getVerdict([1, 2], [], [1, 2])).to.equal(true)
    expect(getVerdict([1, 2], [], [2, 1])).to.equal(true)
    expect(getVerdict([1, 2, 3], [], [3, 1, 2])).to.equal(true)
  })

  it('should ignore selected neutral lines during correct assertion', () => {
    expect(getVerdict([1, 2], [3, 4], [1, 2, 3])).to.equal(true)
    expect(getVerdict([1, 2], [3, 4], [1, 2, 4])).to.equal(true)
    expect(getVerdict([1, 2], [3, 4], [1, 2, 3, 4])).to.equal(true)
  })

  it('should assert missing vuln lines as wrong', () => {
    expect(getVerdict([1, 2], [], [1])).to.equal(false)
    expect(getVerdict([1, 2], [], [2])).to.equal(false)
    expect(getVerdict([1, 2], [3], [2, 3])).to.equal(false)
    expect(getVerdict([1, 2], [3], [1, 3])).to.equal(false)
    expect(getVerdict([1, 2], [3, 4], [3, 4])).to.equal(false)
  })

  it('should assert additionally selected lines as wrong', () => {
    expect(getVerdict([1, 2], [], [1, 2, 3])).to.equal(false)
    expect(getVerdict([1, 2], [3], [1, 2, 3, 4])).to.equal(false)
  })

  it('should assert lack of selected lines as wrong', () => {
    expect(getVerdict([1, 2], [], [])).to.equal(false)
  })

  it('should assert empty edge case as correct', () => {
    expect(getVerdict([], [], [])).to.equal(true)
  })

  describe('checkVulnLines', () => {
    let res: any

    beforeEach(() => {
      res = { __: sinon.stub().returnsArg(0), status: sinon.stub().returnsThis(), json: sinon.spy() }
    })

    afterEach(() => {
      sinon.restore()
    })

    it('should not reveal the vulnerable lines when the challenge info has no hints field', async () => {
      const key = 'loginAdminChallenge'
      const readFileSync = fs.readFileSync
      sinon.stub(fs, 'readFileSync').callsFake(((path: string, options: any) => path.endsWith('.info.yml') ? 'fixes: []\n' : readFileSync(path, options)) as any)
      accuracy.storeFindItVerdict(key, false)
      accuracy.storeFindItVerdict(key, false)

      await checkVulnLines()({ body: { key, selectedLines: [] } } as any, res, sinon.spy())

      expect(res.json).to.have.been.calledWith({ verdict: false, hint: undefined })
    })

    it('should reveal the vulnerable lines after the first attempt when the hints list is empty', async () => {
      const key = 'adminSectionChallenge'
      const readFileSync = fs.readFileSync
      sinon.stub(fs, 'readFileSync').callsFake(((path: string, options: any) => path.endsWith('.info.yml') ? 'fixes: []\nhints: []\n' : readFileSync(path, options)) as any)
      accuracy.storeFindItVerdict(key, false)

      await checkVulnLines()({ body: { key, selectedLines: [] } } as any, res, sinon.spy())

      expect(res.json).to.have.been.calledWith(sinon.match({ verdict: false, hint: sinon.match(/responsible for this vulnerability/) }))
    })

    it('should show the last configured hint instead of the vulnerable lines on the attempt before they are revealed', async () => {
      const key = 'loginBenderChallenge'
      const hints = loadCodingChallengeInfo(key)?.hints ?? []
      expect(hints.length).to.be.greaterThan(0)
      for (let i = 0; i < hints.length; i++) accuracy.storeFindItVerdict(key, false)

      await checkVulnLines()({ body: { key, selectedLines: [] } } as any, res, sinon.spy())

      expect(res.json).to.have.been.calledWith({ verdict: false, hint: hints[hints.length - 1] })
    })

    it('should reveal the vulnerable lines once all configured hints were shown', async () => {
      const key = 'loginJimChallenge'
      const hints = loadCodingChallengeInfo(key)?.hints ?? []
      for (let i = 0; i <= hints.length; i++) accuracy.storeFindItVerdict(key, false)

      await checkVulnLines()({ body: { key, selectedLines: [] } } as any, res, sinon.spy())

      expect(res.json).to.have.been.calledWith(sinon.match({ verdict: false, hint: sinon.match(/responsible for this vulnerability/) }))
    })
  })
})
