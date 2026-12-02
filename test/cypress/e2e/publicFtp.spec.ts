describe('/ftp', () => {
  it('should not serve a directory listing', () => {
    cy.request({ url: '/ftp', failOnStatusCode: false }).its('status').should('eq', 404)
  })

  it('should not serve confidential files', () => {
    for (const file of ['acquisitions.md', 'incident-support.kdbx', 'coupons_2013.md.bak%2500.md', 'package.json.bak%2500.md', 'eastere.gg%2500.md', 'suspicious_errors.yml%2500.md', 'encrypt.pyc%2500.md']) {
      cy.request({ url: `/ftp/${file}`, failOnStatusCode: false }).its('status').should('eq', 404)
    }
  })

  it('should serve the public legal information file', () => {
    cy.request('/ftp/legal.md').its('status').should('eq', 200)
  })
})
