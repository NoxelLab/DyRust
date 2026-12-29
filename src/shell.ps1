$dyCmd = Get-Command dyrust -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$global:DyRustPath = if ($null -ne $dyCmd) { $dyCmd.Source } else { $null }
function global:Invoke-DyRustCargo {
    $__dy_hasArray = $false
    foreach ($__dy_item in $args) {
        if ($__dy_item -is [System.Array]) {
            $__dy_hasArray = $true
            break
        }
    }
    $__dy_stmtProp = $MyInvocation.PSObject.Properties['Statement']
    $__dy_source = if ($null -ne $__dy_stmtProp -and $__dy_stmtProp.Value) {
        [string]$__dy_stmtProp.Value
    } else {
        $__dy_cs = Get-PSCallStack
        $__dy_posProp = if ($__dy_cs.Count -gt 1 -and $null -ne $__dy_cs[1]) {
            $__dy_cs[1].PSObject.Properties['Position']
        } else {
            $null
        }
        $__dy_posVal = if ($null -ne $__dy_posProp) { $__dy_posProp.Value } else { $null }
        $__dy_posTextProp = if ($null -ne $__dy_posVal) {
            $__dy_posVal.PSObject.Properties['Text']
        } else {
            $null
        }
        $__dy_callLine = $MyInvocation.ScriptLineNumber
        $__dy_callCol = $MyInvocation.OffsetInLine
        $__dy_posMatches = ($null -ne $__dy_posVal) -and
            ($__dy_callLine -ge $__dy_posVal.StartLineNumber) -and
            ($__dy_callLine -le $__dy_posVal.EndLineNumber) -and
            ($__dy_callLine -gt $__dy_posVal.StartLineNumber -or $__dy_callCol -ge $__dy_posVal.StartColumnNumber) -and
            ($__dy_callLine -lt $__dy_posVal.EndLineNumber -or $__dy_callCol -lt $__dy_posVal.EndColumnNumber)
        if ($__dy_posMatches -and $null -ne $__dy_posTextProp -and $__dy_posTextProp.Value) {
            [string]$__dy_posTextProp.Value
        } elseif ($MyInvocation.OffsetInLine -gt 0 -and $MyInvocation.Line) {
            $MyInvocation.Line.Substring($MyInvocation.OffsetInLine - 1)
        } elseif ($null -ne $__dy_posTextProp -and $__dy_posTextProp.Value) {
            [string]$__dy_posTextProp.Value
        } else {
            ''
        }
    }
    $__dy_commaIndices = [Collections.Generic.HashSet[int]]::new()
    $__dy_stopArgIdx = -1
    $__dy_argsInsertAt = $null
    $__dy_needsAst = $__dy_source -and ($__dy_hasArray -or ($__dy_source -match '(?:^|\s)--%?(?:\s|$|[;|&})])'))
    if ($__dy_needsAst) {
        $__dy_callStack = Get-PSCallStack
        $__dy_crossMod = $false
        $__dy_defMod = $ExecutionContext.SessionState.Module
        for ($__dy_fi = 1; $__dy_fi -lt $__dy_callStack.Count; $__dy_fi++) {
            $__dy_frame = $__dy_callStack[$__dy_fi]
            $__dy_invProp = if ($null -ne $__dy_frame) { $__dy_frame.PSObject.Properties['InvocationInfo'] } else { $null }
            $__dy_inv = if ($null -ne $__dy_invProp) { $__dy_invProp.Value } else { $null }
            $__dy_cmdProp = if ($null -ne $__dy_inv) { $__dy_inv.PSObject.Properties['MyCommand'] } else { $null }
            $__dy_cmd = if ($null -ne $__dy_cmdProp) { $__dy_cmdProp.Value } else { $null }
            $__dy_modProp = if ($null -ne $__dy_cmd) { $__dy_cmd.PSObject.Properties['Module'] } else { $null }
            $__dy_mod = if ($null -ne $__dy_modProp) { $__dy_modProp.Value } else { $null }
            if ($null -ne $__dy_mod -and $__dy_mod -ne $__dy_defMod) {
                $__dy_crossMod = $true
                break
            }
        }
        $__dy_resolve = {
            param($vp)
            $bare = if ($vp.UserPath.Contains(':')) { $vp.UserPath.Split(':', 2)[1] } else { $vp.UserPath }
            if ($vp.IsGlobal) {
                return Get-Variable -Name $bare -Scope Global -ErrorAction SilentlyContinue
            }
            if ($__dy_crossMod) {
                return $null
            }
            if ($vp.IsScript) {
                return Get-Variable -Name $bare -Scope Script -ErrorAction SilentlyContinue
            }
            if ($vp.IsLocal -or $vp.IsPrivate) {
                return Get-Variable -Name $bare -Scope 3 -ErrorAction SilentlyContinue
            }
            if ($vp.IsUnqualified) {
                for ($s = 3; $s -lt 64; $s++) {
                    try {
                        $v = Get-Variable -Name $bare -Scope $s -ErrorAction SilentlyContinue
                        if ($null -ne $v -and ($s -eq 3 -or ($v.Options -band [System.Management.Automation.ScopedItemOptions]::Private) -eq 0)) {
                            return $v
                        }
                    } catch [System.ArgumentOutOfRangeException] {
                        break
                    }
                }
            }
            return $null
        }
        $__dy_measureSplat = {
            param($elem)
            $v = & $__dy_resolve $elem.VariablePath
            if ($null -eq $v) {
                return @{ Resolved = $false; Count = 0; IsDict = $false }
            }
            $val = $v.Value
            if ($null -eq $val) {
                return @{ Resolved = $true; Count = 1; IsDict = $false }
            }
            if ($val -is [System.Collections.IDictionary]) {
                return @{ Resolved = $true; Count = ($val.Count * 2); IsDict = $true }
            }
            if ($val -is [System.Collections.ICollection]) {
                return @{ Resolved = $true; Count = $val.Count; IsDict = $false }
            }
            if ($val -is [string]) {
                return @{ Resolved = $true; Count = $val.Length; IsDict = $false }
            }
            if ($val -is [System.Collections.IEnumerable]) {
                $c = 0
                foreach ($e in $val) { $c++ }
                return @{ Resolved = $true; Count = $c; IsDict = $false }
            }
            return @{ Resolved = $true; Count = 1; IsDict = $false }
        }
        $__dy_ast = [System.Management.Automation.Language.Parser]::ParseInput($__dy_source, [ref]$null, [ref]$null)
        $__dy_invName = $MyInvocation.InvocationName
        $__dy_cmdAst = $__dy_ast.Find({
            param($n)
            if ($n -isnot [System.Management.Automation.Language.CommandAst] -or $n.CommandElements.Count -eq 0) {
                return $false
            }
            $c0 = $n.CommandElements[0]
            if ($c0 -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
                return ($c0.Value -ieq $__dy_invName -or $c0.Value -ieq 'cargo')
            }
            return ($c0.Extent.Text -ieq $__dy_invName -or $c0.Extent.Text -ieq 'cargo')
        }, $true)
        if ($null -ne $__dy_cmdAst) {
            $__dy_argElems = @($__dy_cmdAst.CommandElements | Select-Object -Skip 1 | Where-Object {
                $_ -isnot [System.Management.Automation.Language.RedirectionAst]
            })
            $__dy_stopAstIdx = -1
            for ($__dy_i = 0; $__dy_i -lt $__dy_argElems.Count; $__dy_i++) {
                if ($__dy_argElems[$__dy_i].Extent.Text -ceq '--%') {
                    $__dy_stopAstIdx = $__dy_i
                    break
                }
            }
            $__dy_astEnd = if ($__dy_stopAstIdx -ge 0) { $__dy_stopAstIdx } else { $__dy_argElems.Count }
            $__dy_argIdx = 0
            $__dy_aligned = $true
            $__dy_dashDashIdx = -1
            for ($__dy_i = 0; $__dy_i -lt $__dy_astEnd; $__dy_i++) {
                $__dy_elem = $__dy_argElems[$__dy_i]
                if ($__dy_elem -is [System.Management.Automation.Language.VariableExpressionAst] -and $__dy_elem.Splatted) {
                    $__dy_m = & $__dy_measureSplat $__dy_elem
                    if (-not $__dy_m.Resolved) {
                        $__dy_aligned = $false
                    } else {
                        $__dy_argIdx += $__dy_m.Count
                    }
                } elseif ($__dy_elem -is [System.Management.Automation.Language.CommandParameterAst] -and $null -ne $__dy_elem.Argument) {
                    $__dy_argIdx += 2
                } elseif ($__dy_dashDashIdx -lt 0 -and $__dy_elem.Extent.Text -ceq '--') {
                    $__dy_dashDashIdx = $__dy_i
                } else {
                    if ($__dy_aligned -and $__dy_elem -is [System.Management.Automation.Language.ArrayLiteralAst]) {
                        [void]$__dy_commaIndices.Add($__dy_argIdx)
                    }
                    $__dy_argIdx += 1
                }
            }
            if ($__dy_stopAstIdx -ge 0) {
                if ($__dy_aligned -and $__dy_argIdx -lt $args.Count -and $args[$__dy_argIdx] -is [string] -and $args[$__dy_argIdx] -ceq '--%') {
                    $__dy_stopArgIdx = $__dy_argIdx
                } else {
                    for ($__dy_k = $args.Count - 1; $__dy_k -ge 0; $__dy_k--) {
                        if ($args[$__dy_k] -is [string] -and $args[$__dy_k] -ceq '--%') {
                            $__dy_stopArgIdx = $__dy_k
                            break
                        }
                    }
                }
            }
            if ($__dy_dashDashIdx -ge 0) {
                $__dy_preStopCount = if ($__dy_stopArgIdx -ge 0) { $__dy_stopArgIdx } else { $args.Count }
                $__dy_headCount = 0
                $__dy_headResolved = $true
                $__dy_headHasDict = $false
                for ($__dy_i = 0; $__dy_i -lt $__dy_dashDashIdx; $__dy_i++) {
                    $__dy_elem = $__dy_argElems[$__dy_i]
                    if ($__dy_elem -is [System.Management.Automation.Language.VariableExpressionAst] -and $__dy_elem.Splatted) {
                        $__dy_m = & $__dy_measureSplat $__dy_elem
                        if (-not $__dy_m.Resolved) { $__dy_headResolved = $false }
                        else {
                            if ($__dy_m.IsDict) { $__dy_headHasDict = $true }
                            $__dy_headCount += $__dy_m.Count
                        }
                    } elseif ($__dy_elem -is [System.Management.Automation.Language.CommandParameterAst] -and $null -ne $__dy_elem.Argument) {
                        $__dy_headCount += 2
                    } else {
                        $__dy_headCount += 1
                    }
                }
                $__dy_tailCount = 0
                $__dy_tailResolved = $true
                $__dy_tailHasSplat = $false
                $__dy_tailHasDict = $false
                for ($__dy_i = $__dy_dashDashIdx + 1; $__dy_i -lt $__dy_astEnd; $__dy_i++) {
                    $__dy_elem = $__dy_argElems[$__dy_i]
                    if ($__dy_elem -is [System.Management.Automation.Language.VariableExpressionAst] -and $__dy_elem.Splatted) {
                        $__dy_tailHasSplat = $true
                        $__dy_m = & $__dy_measureSplat $__dy_elem
                        if (-not $__dy_m.Resolved) { $__dy_tailResolved = $false }
                        else {
                            if ($__dy_m.IsDict) { $__dy_tailHasDict = $true }
                            $__dy_tailCount += $__dy_m.Count
                        }
                    } elseif ($__dy_elem -is [System.Management.Automation.Language.CommandParameterAst] -and $null -ne $__dy_elem.Argument) {
                        $__dy_tailCount += 2
                    } else {
                        $__dy_tailCount += 1
                    }
                }
                if (-not (($__dy_headHasDict -or $__dy_tailHasDict) -and $PSVersionTable.PSVersion.Major -ge 6)) {
                    $__dy_argsInsertAt = if ($__dy_headResolved -and $__dy_tailResolved -and ($__dy_headCount + $__dy_tailCount) -eq $__dy_preStopCount) {
                        $__dy_headCount
                    } elseif (-not $__dy_tailHasSplat -or $__dy_tailResolved) {
                        [Math]::Max(0, $__dy_preStopCount - $__dy_tailCount)
                    } elseif ($__dy_headResolved) {
                        [Math]::Min($__dy_headCount, $__dy_preStopCount)
                    } else {
                        $null
                    }
                }
            }
        }
    }
    $__dy_endIdx = if ($__dy_stopArgIdx -ge 0) { $__dy_stopArgIdx } else { $args.Count }
    $__dy_forward = [Collections.Generic.List[object]]::new()
    $__dy_argToFwd = New-Object 'int[]' ($__dy_endIdx + 1)
    for ($__dy_k = 0; $__dy_k -lt $__dy_endIdx; $__dy_k++) {
        $__dy_argToFwd[$__dy_k] = $__dy_forward.Count
        $__dy_item = $args[$__dy_k]
        if ($__dy_item -is [System.Array]) {
            $__dy_flat = [Collections.Generic.List[object]]::new()
            $__dy_stack = [Collections.Generic.Stack[object]]::new()
            $__dy_stack.Push($__dy_item)
            while ($__dy_stack.Count -gt 0) {
                $__dy_cur = $__dy_stack.Pop()
                if ($__dy_cur -is [System.Array]) {
                    if ($__dy_cur.Rank -eq 1 -and $__dy_cur.GetLowerBound(0) -eq 0) {
                        for ($__dy_j = $__dy_cur.Count - 1; $__dy_j -ge 0; $__dy_j--) {
                            $__dy_stack.Push($__dy_cur[$__dy_j])
                        }
                    } else {
                        $__dy_tmp = [Collections.Generic.List[object]]::new()
                        foreach ($__dy_e in $__dy_cur) { $__dy_tmp.Add($__dy_e) }
                        for ($__dy_j = $__dy_tmp.Count - 1; $__dy_j -ge 0; $__dy_j--) {
                            $__dy_stack.Push($__dy_tmp[$__dy_j])
                        }
                    }
                } else {
                    $__dy_flat.Add($__dy_cur)
                }
            }
            if ($__dy_commaIndices.Contains($__dy_k)) {
                $__dy_forward.Add(($__dy_flat.ToArray() -join ','))
            } else {
                foreach ($__dy_elem in $__dy_flat) {
                    $__dy_forward.Add($__dy_elem)
                }
            }
        } else {
            $__dy_forward.Add($__dy_item)
        }
    }
    $__dy_argToFwd[$__dy_endIdx] = $__dy_forward.Count
    if ($__dy_stopArgIdx -ge 0) {
        $__dy_psNativePref = Get-Variable -Name PSNativeCommandArgumentPassing -ErrorAction SilentlyContinue
        $__dy_legacyNative = ($PSVersionTable.PSVersion.Major -lt 7) -or ($null -ne $__dy_psNativePref -and [string]$__dy_psNativePref.Value -eq 'Legacy')
        $__dy_rawParts = [Collections.Generic.List[string]]::new()
        for ($__dy_k = $__dy_stopArgIdx + 1; $__dy_k -lt $args.Count; $__dy_k++) {
            $__dy_rawParts.Add([string]$args[$__dy_k])
        }
        $__dy_rawTail = ($__dy_rawParts.ToArray() -join ' ')
        $__dy_expanded = [regex]::Replace($__dy_rawTail, '%([^%]+)%', {
            param($m)
            $v = [Environment]::GetEnvironmentVariable($m.Groups[1].Value)
            if ($null -ne $v) { $v } else { $m.Value }
        })
        $__dy_pos = 0
        $__dy_len = $__dy_expanded.Length
        while ($__dy_pos -lt $__dy_len) {
            while ($__dy_pos -lt $__dy_len -and ($__dy_expanded[$__dy_pos] -eq ' ' -or $__dy_expanded[$__dy_pos] -eq "`t")) {
                $__dy_pos++
            }
            if ($__dy_pos -ge $__dy_len) { break }
            $__dy_sb = [Text.StringBuilder]::new()
            $__dy_inQuotes = $false
            while ($__dy_pos -lt $__dy_len) {
                $__dy_ch = $__dy_expanded[$__dy_pos]
                if ($__dy_ch -eq '\') {
                    $__dy_bs = 0
                    while ($__dy_pos -lt $__dy_len -and $__dy_expanded[$__dy_pos] -eq '\') {
                        $__dy_bs++
                        $__dy_pos++
                    }
                    if ($__dy_pos -lt $__dy_len -and $__dy_expanded[$__dy_pos] -eq '"') {
                        [void]$__dy_sb.Append('\', [int][Math]::Floor($__dy_bs / 2))
                        if (($__dy_bs % 2) -eq 1) {
                            [void]$__dy_sb.Append('"')
                            $__dy_pos++
                        } else {
                            if ($__dy_inQuotes -and ($__dy_pos + 1) -lt $__dy_len -and $__dy_expanded[$__dy_pos + 1] -eq '"') {
                                [void]$__dy_sb.Append('"')
                                $__dy_pos += 2
                            } else {
                                $__dy_inQuotes = -not $__dy_inQuotes
                                $__dy_pos++
                            }
                        }
                    } else {
                        [void]$__dy_sb.Append('\', $__dy_bs)
                    }
                } elseif ($__dy_ch -eq '"') {
                    if ($__dy_inQuotes -and ($__dy_pos + 1) -lt $__dy_len -and $__dy_expanded[$__dy_pos + 1] -eq '"') {
                        [void]$__dy_sb.Append('"')
                        $__dy_pos += 2
                    } else {
                        $__dy_inQuotes = -not $__dy_inQuotes
                        $__dy_pos++
                    }
                } elseif (-not $__dy_inQuotes -and ($__dy_ch -eq ' ' -or $__dy_ch -eq "`t")) {
                    break
                } else {
                    [void]$__dy_sb.Append($__dy_ch)
                    $__dy_pos++
                }
            }
            $__dy_tok = $__dy_sb.ToString()
            if ($__dy_legacyNative) {
                $__dy_q = [char]34
                if ($__dy_tok.Length -eq 0) {
                    $__dy_tok = $__dy_q + $__dy_q
                } elseif ($__dy_tok -match "[ `t]") {
                    $__dy_tok = [regex]::Replace($__dy_tok, "(\\*)" + $__dy_q, "`$1`$1" + $__dy_q + $__dy_q)
                    $__dy_tok = [regex]::Replace($__dy_tok, "(\\+)$", "`$1`$1")
                } else {
                    $__dy_tok = [regex]::Replace($__dy_tok, "(\\*)" + $__dy_q, "`$1`$1\" + $__dy_q)
                }
            }
            $__dy_forward.Add($__dy_tok)
        }
    }
    if ($null -ne $__dy_argsInsertAt -and $__dy_argsInsertAt -ge 0 -and $__dy_argsInsertAt -le $__dy_endIdx) {
        $__dy_forward.Insert($__dy_argToFwd[$__dy_argsInsertAt], '--')
    }
    $__dy_finalArgs = $__dy_forward.ToArray()
    $__dy_exe = $global:DyRustPath
    if ($__dy_exe -and -not (Test-Path -LiteralPath $__dy_exe -PathType Leaf)) {
        $__dy_exe = $null
        $global:DyRustPath = $null
    }
    if (-not $__dy_exe) {
        $__dy_found = Get-Command dyrust -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -ne $__dy_found) {
            $__dy_exe = $__dy_found.Source
            $global:DyRustPath = $__dy_exe
        }
    }
    if ($__dy_exe) {
        if ($MyInvocation.ExpectingInput) {
            $input | & $__dy_exe cargo @__dy_finalArgs
        } else {
            & $__dy_exe cargo @__dy_finalArgs
        }
    } else {
        $__dy_realCargo = (Get-Command cargo -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
        if ($MyInvocation.ExpectingInput) {
            $input | & $__dy_realCargo @__dy_finalArgs
        } else {
            & $__dy_realCargo @__dy_finalArgs
        }
    }
}
Set-Alias -Scope Global -Name cargo -Value Invoke-DyRustCargo
