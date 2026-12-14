describe('challenge "Password Hash Leak"', () => {
  beforeEach(() => {
    cy.login({ email: 'admin@juice-sh.op', password: 'admin123' })
  })

  it('should not leak the password hash via fields parameter', () => {
    cy.request({
      method: 'GET',
      url: '/rest/user/whoami?fields=id,email,password'
    }).then((res) => {
      expect(res.body.user).not.to.have.property('password')
      cy.request('/api/Challenges/?name=Password Hash Leak').its('body.data.0.solved').should('equal', false)
    })
  })
})
