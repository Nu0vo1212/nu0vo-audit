// Demo project with intentional vulnerabilities for Nu0vo Security Audit.

export interface Db {
  query(sql: string): Promise<unknown[]>;
}

export async function findUser(db: Db, name: string): Promise<unknown[]> {
  const sql = `SELECT * FROM users WHERE name = '${name}'`;
  return db.query(sql);
}

export function runUserScript(code: string): unknown {
  return eval(code);
}

export function renderProfile(html: string): string {
  return `<div>${html}</div>`;
}
