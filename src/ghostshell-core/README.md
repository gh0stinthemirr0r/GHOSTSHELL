# GhostShell Core Plugin

See also:

* [Settings plugin API](../ghostshell-settings/)
* [Terminal plugin API](../ghostshell-terminal/)
* [Local terminal API](../ghostshell-local/)
* [Linkifier plugin API](../ghostshell-linkifier/)

This module provides:

* tabbed interface services
* toolbar UI
* config file management
* hotkeys
* tab recovery
* logging
* theming

Using the API:

```ts
import { AppService, TabContextMenuItemProvider } from 'ghostshell-core'
```

Exporting your subclasses:

```ts
@NgModule({
  ...
  providers: [
    ...
    { provide: TabContextMenuItemProvider, useClass: MyContextMenu, multi: true },
    ...
  ]
})
```
