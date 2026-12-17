describe('/#/privacy-security/change-password', () => {
  describe('as Morty', () => {
    beforeEach(() => {
      cy.login({
        email: 'morty',
        password: 'focusOnScienceMorty!focusOnScience'
      })
      cy.visit('/#/privacy-security/change-password')
    })

    it('should be able to change password', () => {
      cy.get('#currentPassword').focus().type('focusOnScienceMorty!focusOnScience')
      cy.get('#newPassword').focus().type('GonorrheaCantSeeUs!')
      cy.get('#newPasswordRepeat').focus().type('GonorrheaCantSeeUs!')
      cy.get('#changeButton').click()

      cy.get('.confirmation').should('not.be.hidden')
    })
  })

  describe('challenge "changePasswordBenderChallenge"', () => {
    it('should render an XSS payload in the search query as inert text', () => {
      cy.login({
        email: 'bender',
        password: 'OhG0dPlease1nsertLiquor!'
      })
      cy.on('window:alert', () => {
        throw new Error('search query payload must not execute')
      })
      cy.visit('/#/search?q=%3Ciframe%20src%3D%22javascript%3Aalert(%60xss%60)%22%3E')
      cy.get('#searchValue').should('have.text', '<iframe src="javascript:alert(`xss`)">')
      cy.get('#searchValue iframe').should('not.exist')
    })

    it('should be able to change password without passing current password', () => {
      cy.login({
        email: 'bender',
        password: 'OhG0dPlease1nsertLiquor!'
      })
      cy.window().then((win) => {
        cy.request({
          url: '/rest/user/change-password?new=slurmCl4ssic&repeat=slurmCl4ssic',
          headers: { Authorization: `Bearer ${win.localStorage.getItem('token')}` }
        })
      })
      cy.login({ email: 'bender', password: 'slurmCl4ssic' })

      cy.expectChallengeSolved({ challenge: "Change Bender's Password" })
    })
  })
})
