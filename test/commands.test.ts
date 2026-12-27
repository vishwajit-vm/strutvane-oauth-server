/**
 * The `oauth:*` commands in a real booted app: the secret is shown once and only to a person,
 * `--secret-file` never overwrites or lands in git, destructive commands use the guard, and
 * nothing prints key material.
 */
import { existsSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { DAY, oauthApp, tempDir } from './helpers/app.ts'

type Fx = Awaited<ReturnType<typeof oauthApp>>
type Run = (ctx: unknown) => Promise<{ data?: unknown } | undefined>

interface Ctx {
  readonly lines: string[]
  readonly warnings: string[]
  readonly guarded: { count: number }
}

function command(fx: Fx, name: string): { run: Run } {
  const found = fx.app.commands.find((c) => c.name === name)
  if (found === undefined) throw new Error(`${name} is not registered`)
  return found as unknown as { run: Run }
}

function ctx(
  options: {
    args?: Record<string, unknown>
    flags?: Record<string, unknown>
    tty?: boolean
    env?: Record<string, string>
    json?: boolean
    cwd?: string
    git?: { inside: boolean; ignored: boolean; broken?: string }
  } = {},
): Ctx & Record<string, unknown> {
  const lines: string[] = []
  const warnings: string[] = []
  const guarded = { count: 0 }
  const git = options.git ?? { inside: false, ignored: false }
  return {
    lines,
    warnings,
    guarded,
    args: options.args ?? {},
    flags: {
      scope: [],
      role: [],
      grant: [],
      introspect: false,
      emergency: false,
      'if-due': false,
      ...options.flags,
    },
    cwd: options.cwd ?? tempDir('oauth-cmd-'),
    out: {
      json: options.json ?? false,
      line: (t = '') => lines.push(t),
      success: (t: string) => lines.push(t),
      info: (t: string) => lines.push(t),
      warn: (t: string) => warnings.push(t),
      table: (headers: string[], rows: string[][]) =>
        lines.push([headers, ...rows].map((r) => r.join(' | ')).join('\n')),
      raw: (t: string) => lines.push(t),
    },
    services: {
      isTTY: options.tty ?? true,
      env: options.env ?? {},
      platform: 'linux',
      spawn: async (_cmd: string, args: string[]) => {
        if (args[0] !== 'rev-parse') return { code: git.ignored ? 0 : 1, stdout: '', stderr: '' }
        if (git.broken !== undefined) return { code: 128, stdout: '', stderr: git.broken }
        return git.inside
          ? { code: 0, stdout: 'true\n', stderr: '' }
          : { code: 128, stdout: '', stderr: 'fatal: not a git repository (or any parent)' }
      },
    },
    guardDestructive: () => {
      guarded.count += 1
    },
  }
}

describe('commands', () => {
  it('registers every command and schedules purge and rotation', async () => {
    const fx = await oauthApp()
    const names = fx.app.commands.map((c) => c.name).filter((n) => n.startsWith('oauth:'))
    expect(names.sort()).toEqual([
      'oauth:client:create',
      'oauth:client:list',
      'oauth:client:revoke',
      'oauth:client:secret',
      'oauth:keys:list',
      'oauth:keys:rotate',
      'oauth:purge',
    ])
    const revoke = fx.app.commands.find((c) => c.name === 'oauth:client:revoke') as unknown as {
      destructive?: boolean
    }
    expect(revoke.destructive).toBe(true)
    const entries: string[] = []
    const schedule = {
      command(name: string, args: string[] = []) {
        const entry = [name, ...args].join(' ')
        return {
          hourly: () => entries.push(`${entry} hourly`),
          daily: () => entries.push(`${entry} daily`),
        }
      },
    }
    for (const definition of fx.app.schedules) definition(schedule as never, {} as never)
    expect(entries).toEqual(['oauth:purge hourly', 'oauth:keys:rotate --if-due daily'])
  })

  it('prints the secret once to a terminal, and refuses CI, pipes and --json', async () => {
    const fx = await oauthApp()
    const create = command(fx, 'oauth:client:create')
    const c = ctx({ args: { name: 'Billing' }, flags: { scope: ['invoices:read'] } })
    const result = await create.run(c)
    const secretLine = c.lines.find((l) => l.includes('Client secret: svcs_'))
    expect(secretLine).toBeDefined()
    expect(JSON.stringify(result)).not.toContain('svcs_')
    expect(c.warnings.join(' ')).toMatch(/shown once/)
    for (const refused of [
      ctx({ args: { name: 'x' }, tty: false }),
      ctx({ args: { name: 'x' }, env: { CI: 'true' } }),
      ctx({ args: { name: 'x' }, json: true }),
    ])
      await expect(create.run(refused)).rejects.toThrow(/--secret-file/)
    expect((await fx.rows('oauth_clients')).length).toBe(1)
  })

  it('writes --secret-file exclusively, outside git or ignored only', async () => {
    const fx = await oauthApp()
    const create = command(fx, 'oauth:client:create')
    const dir = tempDir('oauth-secret-')
    const file = join(dir, 'secret.txt')
    await create.run(
      ctx({ args: { name: 'A' }, flags: { 'secret-file': file }, tty: false, env: { CI: '1' } }),
    )
    expect(readFileSync(file, 'utf8')).toMatch(/^svcs_[0-9A-Za-z]{49}\n$/)
    // Never overwritten.
    await expect(
      create.run(ctx({ args: { name: 'B' }, flags: { 'secret-file': file } })),
    ).rejects.toThrow(/new file/)
    // A symlink is not followed.
    const target = join(dir, 'target.txt')
    writeFileSync(target, 'keep')
    const link = join(dir, 'link.txt')
    let linked = true
    try {
      symlinkSync(target, link)
    } catch {
      linked = false // Windows without the privilege
    }
    if (linked) {
      await expect(
        create.run(ctx({ args: { name: 'C' }, flags: { 'secret-file': link } })),
      ).rejects.toThrow(/new file/)
      expect(readFileSync(target, 'utf8')).toBe('keep')
    }
    // Inside a git working tree and not ignored: refused before anything is created.
    const tracked = join(dir, 'tracked.txt')
    await expect(
      create.run(
        ctx({
          args: { name: 'D' },
          flags: { 'secret-file': tracked },
          git: { inside: true, ignored: false },
        }),
      ),
    ).rejects.toThrow(/gitignore/)
    expect(existsSync(tracked)).toBe(false)
    await create.run(
      ctx({
        args: { name: 'E' },
        flags: { 'secret-file': tracked },
        git: { inside: true, ignored: true },
      }),
    )
    expect(existsSync(tracked)).toBe(true)
    await expect(
      create.run(ctx({ args: { name: 'F' }, flags: { 'secret-file': join(dir, 'no', 'x.txt') } })),
    ).rejects.toThrow(/does not exist/)
  })

  it('refuses when git cannot answer inside a repository, and accepts outside one', async () => {
    const fx = await oauthApp()
    const create = command(fx, 'oauth:client:create')
    const repo = tempDir('oauth-repo-')
    mkdirSync(join(repo, '.git'))
    mkdirSync(join(repo, 'secrets'))
    const dubious = "fatal: detected dubious ownership in repository at '/x'"
    const file = join(repo, 'secrets', 'x.txt')
    await expect(
      create.run(
        ctx({
          args: { name: 'G' },
          flags: { 'secret-file': file },
          git: { inside: false, ignored: false, broken: dubious },
        }),
      ),
    ).rejects.toThrow(/Could not ask git/)
    expect(existsSync(file)).toBe(false)
    // The same failure with no repository above is not a reason to refuse.
    const plain = join(tempDir('oauth-plain-'), 'x.txt')
    await create.run(
      ctx({
        args: { name: 'H' },
        flags: { 'secret-file': plain },
        git: { inside: false, ignored: false, broken: dubious },
      }),
    )
    expect(existsSync(plain)).toBe(true)
  })

  it('checks the secret file before changing anything, so a refusal loses no secret', async () => {
    const fx = await oauthApp()
    const client = await fx.client()
    const taken = join(tempDir('oauth-taken-'), 'x.txt')
    writeFileSync(taken, 'keep')
    const before = (await fx.rows('oauth_clients')).length
    await expect(
      command(fx, 'oauth:client:create').run(
        ctx({ args: { name: 'I' }, flags: { 'secret-file': taken } }),
      ),
    ).rejects.toThrow(/new file/)
    expect((await fx.rows('oauth_clients')).length).toBe(before)
    await expect(
      command(fx, 'oauth:client:secret').run(
        ctx({ args: { client: client.id }, flags: { 'keep-old': '0', 'secret-file': taken } }),
      ),
    ).rejects.toThrow(/new file/)
    // The old secret still works: nothing was rotated.
    expect(
      (
        await fx.post(
          '/oauth/token',
          { grant_type: 'client_credentials' },
          { basic: [client.id, client.secret] },
        )
      ).status,
    ).toBe(200)
    expect(readFileSync(taken, 'utf8')).toBe('keep')
    // A service failure after the file was prepared removes the empty file.
    const fresh = join(tempDir('oauth-fresh-'), 'x.txt')
    await expect(
      command(fx, 'oauth:client:secret').run(
        ctx({ args: { client: 'svc_0000000000000000000000' }, flags: { 'secret-file': fresh } }),
      ),
    ).rejects.toThrow()
    expect(existsSync(fresh)).toBe(false)
  })

  it('lists clients without secrets, rotates and revokes', async () => {
    const fx = await oauthApp()
    const client = await fx.client()
    const list = ctx()
    const listed = await command(fx, 'oauth:client:list').run(list)
    expect(JSON.stringify(listed)).toContain(client.id)
    expect(JSON.stringify(listed) + list.lines.join('\n')).not.toContain(client.secret)
    const rotate = ctx({ args: { client: client.id }, flags: { 'keep-old': '0' } })
    await command(fx, 'oauth:client:secret').run(rotate)
    const fresh = /Client secret: (svcs_\S+)/.exec(rotate.lines.join('\n'))?.[1]
    expect(fresh).toBeDefined()
    expect(
      (
        await fx.post(
          '/oauth/token',
          { grant_type: 'client_credentials' },
          { basic: [client.id, client.secret] },
        )
      ).status,
    ).toBe(401)
    expect(
      (
        await fx.post(
          '/oauth/token',
          { grant_type: 'client_credentials' },
          { basic: [client.id, String(fresh)] },
        )
      ).status,
    ).toBe(200)
    await expect(
      command(fx, 'oauth:client:secret').run(
        ctx({ args: { client: client.id }, flags: { 'keep-old': 'x' } }),
      ),
    ).rejects.toThrow(/whole number/)
    const revoke = ctx({ args: { client: client.id } })
    expect(await command(fx, 'oauth:client:revoke').run(revoke)).toMatchObject({
      data: { revoked: true },
    })
    expect(
      await command(fx, 'oauth:client:revoke').run(ctx({ args: { client: client.id } })),
    ).toMatchObject({ data: { revoked: false } })
    await expect(
      command(fx, 'oauth:client:revoke').run(ctx({ args: { client: 'svc_missing' } })),
    ).rejects.toThrow()
  })

  it('keeps the old secret working during the overlap', async () => {
    const fx = await oauthApp()
    const client = await fx.client()
    const secret = await fx.inApp(() =>
      fx.server().clients.rotateSecret(client.id, { keepOldHours: 1 }),
    )
    const basicOld = [client.id, client.secret] as const
    expect(
      (await fx.post('/oauth/token', { grant_type: 'client_credentials' }, { basic: basicOld }))
        .status,
    ).toBe(200)
    expect(
      (
        await fx.post(
          '/oauth/token',
          { grant_type: 'client_credentials' },
          { basic: [client.id, secret] },
        )
      ).status,
    ).toBe(200)
    fx.clock.advance(2 * 3_600_000)
    expect(
      (await fx.post('/oauth/token', { grant_type: 'client_credentials' }, { basic: basicOld }))
        .status,
    ).toBe(401)
  })

  it('rotates and lists keys without key material, guarding --emergency', async () => {
    const fx = await oauthApp()
    const list = ctx()
    const listed = await command(fx, 'oauth:keys:list').run(list)
    expect(JSON.stringify(listed)).not.toMatch(/"d"|private/)
    const planned = ctx()
    expect(await command(fx, 'oauth:keys:rotate').run(planned)).toMatchObject({
      data: { outcome: 'created' },
    })
    expect(await command(fx, 'oauth:keys:rotate').run(ctx())).toMatchObject({
      data: { outcome: 'skipped' },
    })
    expect(
      await command(fx, 'oauth:keys:rotate').run(ctx({ flags: { 'if-due': true } })),
    ).toMatchObject({ data: { outcome: 'skipped' } })
    const emergency = ctx({ flags: { emergency: true } })
    expect(await command(fx, 'oauth:keys:rotate').run(emergency)).toMatchObject({
      data: { outcome: 'created', dropped: 2 },
    })
    expect(emergency.guarded.count).toBe(1)
    const empty = await oauthApp({ key: false })
    const none = ctx()
    await command(empty, 'oauth:keys:list').run(none)
    expect(none.warnings.join(' ')).toMatch(/no signing key/)
    expect(
      await command(empty, 'oauth:keys:rotate').run(ctx({ flags: { 'if-due': true } })),
    ).toMatchObject({ data: { outcome: 'created' } })
  })

  it('rotates when due, and purges only what no token needs', async () => {
    const fx = await oauthApp()
    const client = await fx.client()
    const jwt = await fx.token(client)
    await fx.post('/oauth/revoke', { token: jwt }, { basic: [client.id, client.secret] })
    await fx.inApp(() => fx.server().clients.revoke(client.id))
    fx.clock.advance(91 * DAY)
    expect(
      await command(fx, 'oauth:keys:rotate').run(ctx({ flags: { 'if-due': true } })),
    ).toMatchObject({ data: { outcome: 'created' } })
    fx.clock.advance(2 * DAY)
    const purge = await command(fx, 'oauth:purge').run(ctx())
    expect(purge).toMatchObject({ data: { denylist: 1, grants: 1, secrets: 1, keys: 1 } })
    expect(await command(fx, 'oauth:purge').run(ctx())).toMatchObject({
      data: { denylist: 0, grants: 0, secrets: 0, keys: 0 },
    })
  })

  it('validates client input', async () => {
    const fx = await oauthApp({ tenancy: true })
    const create = command(fx, 'oauth:client:create')
    await expect(create.run(ctx({ args: { name: ' ' } }))).rejects.toThrow(/name/)
    await expect(
      create.run(ctx({ args: { name: 'x' }, flags: { scope: ['nope'] } })),
    ).rejects.toThrow(/scope/)
    await expect(
      create.run(ctx({ args: { name: 'x' }, flags: { scope: ['openid'] } })),
    ).rejects.toThrow(/user/)
    // Tenancy on: a platform client may hold platform scopes only.
    await expect(
      create.run(ctx({ args: { name: 'x' }, flags: { scope: ['invoices:read'] } })),
    ).rejects.toThrow(/platform/)
    await expect(
      create.run(ctx({ args: { name: 'x' }, flags: { scope: ['admin:users'], tenant: 'team-a' } })),
    ).rejects.toThrow(/operatorOnly/)
    await expect(
      create.run(ctx({ args: { name: 'x' }, flags: { role: ['bad role'] } })),
    ).rejects.toThrow(/role/)
    // A tenant client gets no roles until tenant-role checks have a framework contract.
    await expect(
      create.run(
        ctx({
          args: { name: 'x' },
          flags: { scope: ['invoices:read'], tenant: 'team-a', role: ['super-admin'] },
        }),
      ),
    ).rejects.toThrow(/tenant client/)
    // Names with terminal escapes or bidirectional overrides are refused.
    for (const name of ['a\u009b31m', 'evil\u202Egnp.exe'])
      await expect(create.run(ctx({ args: { name } }))).rejects.toThrow(/name/)
    await expect(
      create.run(ctx({ args: { name: 'x' }, flags: { 'secret-days': 'soon' } })),
    ).rejects.toThrow(/whole number/)
    expect(
      await create.run(ctx({ args: { name: 'x' }, flags: { scope: ['reports:read'] } })),
    ).toBeDefined()
    expect(
      await create.run(
        ctx({
          args: { name: 'x' },
          flags: { scope: ['invoices:read'], tenant: 'team-a', 'secret-days': '30' },
        }),
      ),
    ).toBeDefined()
  })
})
