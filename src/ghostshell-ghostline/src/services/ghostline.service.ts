import { Injectable } from '@angular/core'
import type { GhostLineSession } from '../overlay/ghostlineSession'

/** Registry of live GhostLine sessions, for diagnostics (F-412-R03) */
@Injectable({ providedIn: 'root' })
export class GhostLineService {
    readonly sessions = new Set<GhostLineSession>()
}
