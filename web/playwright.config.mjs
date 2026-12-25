// SPDX-License-Identifier: BUSL-1.1
import {defineConfig} from '@playwright/test';
// scripts/conformance_console.py --browser names another engine here.
const browserName=process.env.CRATECTL_CONSOLE_BROWSER??'chromium';
// An action that cannot happen fails after a minute and says what it waited for. The
// limit of a whole journey leaves room for a slow machine.
export default defineConfig({testDir:'./tests',timeout:browserName==='chromium'?180000:420000,workers:1,fullyParallel:false,retries:0,reporter:[['list'],['json']],outputDir:process.env.CRATECTL_CONSOLE_OUTPUT??'../.cache/console-playwright-output',use:{browserName,actionTimeout:60000,...(browserName==='chromium'?{channel:'chromium'}:{}),headless:true,viewport:{width:1440,height:1000},trace:'off',video:'off',screenshot:'off',ignoreHTTPSErrors:false}});
