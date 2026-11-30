# Third-party material in xcr-credits.org

## Phosphor Icons

The icons in `src/icons/` are from [Phosphor Icons](https://phosphoricons.com/), regular
weight, taken unmodified from the npm package `@phosphor-icons/core` version 2.1.1
(`assets/regular/`). Only the icons the site uses are included, renamed as follows:

| File in `src/icons/` | Phosphor icon |
| :--- | :--- |
| `calendar.svg` | `calendar-blank` |
| `download.svg` | `download-simple` |
| `rocket.svg` | `rocket-launch` |
| `seal.svg` | `seal-check` |
| every other file | the icon of the same name |

They are inlined into the generated pages by `tools/build.rs`.

```text
MIT License

Copyright (c) 2023 Phosphor Icons

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
