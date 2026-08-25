/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { AllHtmlEntities as Entities } from 'html-entities'
import config from 'config'
import fs from 'node:fs/promises'

import * as challengeUtils from '../lib/challengeUtils'
import { themes } from '../views/themes/themes'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'

const entities = new Entities()

function safeEvaluate (code: string): any {
  const tokens: Array<{ type: string, value: any }> = []
  let i = 0
  const len = code.length

  while (i < len) {
    const char = code[i]

    if (/\s/.test(char)) {
      i++
      continue
    }

    if (char === '+' || char === '-' || char === '*' || char === '/') {
      tokens.push({ type: 'OPERATOR', value: char })
      i++
      continue
    }

    if (char === '(' || char === ')') {
      tokens.push({ type: 'PAREN', value: char })
      i++
      continue
    }

    // Number literal
    if (/\d/.test(char) || (char === '.' && i + 1 < len && /\d/.test(code[i + 1]))) {
      let numStr = ''
      while (i < len && /[\d.]/.test(code[i])) {
        numStr += code[i]
        i++
      }
      const num = Number(numStr)
      if (isNaN(num)) {
        throw new Error('Invalid number')
      }
      tokens.push({ type: 'NUMBER', value: num })
      continue
    }

    // String literal
    if (char === "'" || char === '"' || char === '`') {
      const quote = char
      let strVal = ''
      let escaped = false
      i++ // skip the opening quote
      while (i < len) {
        const nextChar = code[i]
        if (escaped) {
          if (nextChar === 'n') strVal += '\n'
          else if (nextChar === 'r') strVal += '\r'
          else if (nextChar === 't') strVal += '\t'
          else if (nextChar === 'b') strVal += '\b'
          else if (nextChar === 'f') strVal += '\f'
          else strVal += nextChar
          escaped = false
        } else if (nextChar === '\\') {
          escaped = true
        } else if (nextChar === quote) {
          break
        } else {
          strVal += nextChar
        }
        i++
      }
      if (i >= len || code[i] !== quote) {
        throw new Error('Unterminated string literal')
      }
      i++ // skip the closing quote
      tokens.push({ type: 'STRING', value: strVal })
      continue
    }

    // Identifiers: only allow true, false, null
    if (/[a-zA-Z_$]/.test(char)) {
      let word = ''
      while (i < len && /[a-zA-Z0-9_$]/.test(code[i])) {
        word += code[i]
        i++
      }
      if (word === 'true') {
        tokens.push({ type: 'BOOLEAN', value: true })
      } else if (word === 'false') {
        tokens.push({ type: 'BOOLEAN', value: false })
      } else if (word === 'null') {
        tokens.push({ type: 'NULL', value: null })
      } else {
        throw new Error(`Unexpected identifier: ${word}`)
      }
      continue
    }

    throw new Error(`Unexpected character: ${char}`)
  }

  let tokenIdx = 0

  function peek () {
    return tokens[tokenIdx]
  }

  function consume (expectedType?: string) {
    const t = tokens[tokenIdx]
    if (!t) {
      throw new Error('Unexpected end of input')
    }
    if (expectedType && t.type !== expectedType) {
      throw new Error(`Expected token type ${expectedType} but got ${t.type}`)
    }
    tokenIdx++
    return t
  }

  function parseExpr (): any {
    let val = parseTerm()
    while (tokenIdx < tokens.length) {
      const t = peek()
      if (t && t.type === 'OPERATOR' && (t.value === '+' || t.value === '-')) {
        consume()
        const right = parseTerm()
        if (t.value === '+') {
          val = val + right
        } else {
          val = val - right
        }
      } else {
        break
      }
    }
    return val
  }

  function parseTerm (): any {
    let val = parseFactor()
    while (tokenIdx < tokens.length) {
      const t = peek()
      if (t && t.type === 'OPERATOR' && (t.value === '*' || t.value === '/')) {
        consume()
        const right = parseFactor()
        if (t.value === '*') {
          val = val * right
        } else {
          val = val / right
        }
      } else {
        break
      }
    }
    return val
  }

  function parseFactor (): any {
    const t = peek()
    if (!t) {
      throw new Error('Unexpected end of expression')
    }
    if (t.type === 'NUMBER' || t.type === 'STRING' || t.type === 'BOOLEAN' || t.type === 'NULL') {
      consume()
      return t.value
    }
    if (t.type === 'PAREN' && t.value === '(') {
      consume()
      const val = parseExpr()
      consume('PAREN') // should be ')'
      return val
    }
    throw new Error(`Unexpected token in expression: ${t.type} (${t.value})`)
  }

  const result = parseExpr()
  if (tokenIdx < tokens.length) {
    throw new Error('Unexpected extra tokens at end of expression')
  }
  return result
}

function favicon () {
  return utils.extractFilename(config.get('application.favicon'))
}

export function getUserProfile () {
  return async (req: Request, res: Response, next: NextFunction) => {
    let template: string
    try {
      template = await fs.readFile('views/userProfile.pug', { encoding: 'utf-8' })
    } catch (err) {
      next(err)
      return
    }

    const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
    if (!loggedInUser) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress)); return
    }

    let user: UserModel | null
    try {
      user = await UserModel.findByPk(loggedInUser.data.id)
    } catch (error) {
      next(error)
      return
    }

    if (!user) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
      return
    }

    let username = user.username

    if (username?.match(/#{(.*)}/) !== null && utils.isChallengeEnabled(challenges.usernameXssChallenge)) {
      req.app.locals.abused_ssti_bug = true
      const code = username?.substring(2, username.length - 1)
      try {
        if (!code) {
          throw new Error('Username is null')
        }
        username = safeEvaluate(code)
      } catch (err) {
        username = '\\' + username
      }
    } else {
      username = '\\' + username
    }

    const themeKey = config.get<string>('application.theme') as keyof typeof themes
    const theme = themes[themeKey] || themes['bluegrey-lightgreen']

    if (username) {
      template = template.replace(/_username_/g, username)
    }
    template = template.replace(/_emailHash_/g, security.hash(user?.email))
    template = template.replace(/_title_/g, entities.encode(config.get<string>('application.name')))
    template = template.replace(/_favicon_/g, favicon())
    template = template.replace(/_bgColor_/g, theme.bgColor)
    template = template.replace(/_textColor_/g, theme.textColor)
    template = template.replace(/_navColor_/g, theme.navColor)
    template = template.replace(/_primLight_/g, theme.primLight)
    template = template.replace(/_primDark_/g, theme.primDark)
    template = template.replace(/_logo_/g, utils.extractFilename(config.get('application.logo')))

    try {
      const pug = (await import('pug')).default
      const fn = pug.compile(template)
      const CSP = `img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`

      challengeUtils.solveIf(challenges.usernameXssChallenge, () => {
        return username && user?.profileImage.match(/;[ ]*script-src(.)*'unsafe-inline'/g) !== null && utils.contains(username, '<script>alert(`xss`)</script>')
      })

      res.set({
        'Content-Security-Policy': CSP
      })

      res.send(fn(user))
    } catch (err) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
    }
  }
}
