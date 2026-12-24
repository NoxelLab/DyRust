$dyCmd = Get-Command dyrust -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$global:DyRustPath = if ($null -ne $dyCmd) { $dyCmd.Source } else { $null }
function global:Invoke-DyRustCargo {
    $__dy_forward = [Collections.Generic.List[object]]::new()
    foreach ($__dy_item in $args) {
        if ($__dy_item -is [System.Array]) {
            $__dy_flat = [Collections.Generic.List[object]]::new()
            $__dy_stack = [Collections.Generic.Stack[object]]::new()
            $__dy_stack.Push($__dy_item)
            while ($__dy_stack.Count -gt 0) {
                $__dy_cur = $__dy_stack.Pop()
                if ($__dy_cur -is [System.Array]) {
                    if ($__dy_cur.Rank -eq 1 -and $__dy_cur.GetLowerBound(0) -eq 0) {
                        for ($__dy_k = $__dy_cur.Count - 1; $__dy_k -ge 0; $__dy_k--) {
                            $__dy_stack.Push($__dy_cur[$__dy_k])
                        }
                    } else {
                        $__dy_tmp = [Collections.Generic.List[object]]::new()
                        foreach ($__dy_e in $__dy_cur) { $__dy_tmp.Add($__dy_e) }
                        for ($__dy_k = $__dy_tmp.Count - 1; $__dy_k -ge 0; $__dy_k--) {
                            $__dy_stack.Push($__dy_tmp[$__dy_k])
                        }
                    }
                } else {
                    $__dy_flat.Add($__dy_cur)
                }
            }
            $__dy_forward.Add(($__dy_flat.ToArray() -join ','))
        } else {
            $__dy_forward.Add($__dy_item)
        }
    }
    $__dy_stmtProp = $MyInvocation.PSObject.Properties['Statement']
    $__dy_source = if ($null -ne $__dy_stmtProp -and $__dy_stmtProp.Value) {
        [string]$__dy_stmtProp.Value
    } elseif ($MyInvocation.OffsetInLine -gt 0) {
        $MyInvocation.Line.Substring($MyInvocation.OffsetInLine - 1)
    } else {
        ''
    }
    if ($__dy_source -match '(?:^|\s)--(?:\s|$|[;|&})])') {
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
                return Get-Variable -Name $bare -Scope 2 -ErrorAction SilentlyContinue
            }
            if ($vp.IsUnqualified) {
                for ($s = 2; $s -lt 64; $s++) {
                    try {
                        $v = Get-Variable -Name $bare -Scope $s -ErrorAction SilentlyContinue
                        if ($null -ne $v -and ($s -eq 2 -or ($v.Options -band [System.Management.Automation.ScopedItemOptions]::Private) -eq 0)) {
                            return $v
                        }
                    } catch [System.ArgumentOutOfRangeException] {
                        break
                    }
                }
            }
            return $null
        }
        $__dy_ast = [System.Management.Automation.Language.Parser]::ParseInput($__dy_source, [ref]$null, [ref]$null)
        $__dy_cmdAst = $__dy_ast.Find({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)
        if ($null -ne $__dy_cmdAst) {
            $__dy_argElems = @($__dy_cmdAst.CommandElements | Select-Object -Skip 1 | Where-Object {
                $_ -isnot [System.Management.Automation.Language.RedirectionAst]
            })
            for ($__dy_i = 0; $__dy_i -lt $__dy_argElems.Count; $__dy_i++) {
                if ($__dy_argElems[$__dy_i].Extent.Text -ceq '--') {
                    $__dy_headElems = @($__dy_argElems | Select-Object -First $__dy_i)
                    $__dy_tailElems = @($__dy_argElems | Select-Object -Skip ($__dy_i + 1))
                    $__dy_headCount = 0
                    $__dy_headResolved = $true
                    $__dy_headHasDict = $false
                    foreach ($__dy_elem in $__dy_headElems) {
                        if ($__dy_elem -is [System.Management.Automation.Language.VariableExpressionAst] -and $__dy_elem.Splatted) {
                            $__dy_var = & $__dy_resolve $__dy_elem.VariablePath
                            if ($null -eq $__dy_var) {
                                $__dy_headResolved = $false
                                continue
                            }
                            $__dy_val = $__dy_var.Value
                            if ($null -eq $__dy_val) {
                                $__dy_headCount += 1
                            } elseif ($__dy_val -is [System.Collections.IDictionary]) {
                                $__dy_headHasDict = $true
                                $__dy_headCount += $__dy_val.Count * 2
                            } elseif ($__dy_val -is [System.Collections.ICollection]) {
                                $__dy_headCount += $__dy_val.Count
                            } elseif ($__dy_val -is [string]) {
                                $__dy_headCount += $__dy_val.Length
                            } elseif ($__dy_val -is [System.Collections.IEnumerable]) {
                                $__dy_c = 0
                                foreach ($__dy_e in $__dy_val) { $__dy_c++ }
                                $__dy_headCount += $__dy_c
                            } else {
                                $__dy_headCount += 1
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
                    foreach ($__dy_elem in $__dy_tailElems) {
                        if ($__dy_elem -is [System.Management.Automation.Language.VariableExpressionAst] -and $__dy_elem.Splatted) {
                            $__dy_tailHasSplat = $true
                            $__dy_var = & $__dy_resolve $__dy_elem.VariablePath
                            if ($null -eq $__dy_var) {
                                $__dy_tailResolved = $false
                                continue
                            }
                            $__dy_val = $__dy_var.Value
                            if ($null -eq $__dy_val) {
                                $__dy_tailCount += 1
                            } elseif ($__dy_val -is [System.Collections.IDictionary]) {
                                $__dy_tailHasDict = $true
                                $__dy_tailCount += $__dy_val.Count * 2
                            } elseif ($__dy_val -is [System.Collections.ICollection]) {
                                $__dy_tailCount += $__dy_val.Count
                            } elseif ($__dy_val -is [string]) {
                                $__dy_tailCount += $__dy_val.Length
                            } elseif ($__dy_val -is [System.Collections.IEnumerable]) {
                                $__dy_c = 0
                                foreach ($__dy_e in $__dy_val) { $__dy_c++ }
                                $__dy_tailCount += $__dy_c
                            } else {
                                $__dy_tailCount += 1
                            }
                        } elseif ($__dy_elem -is [System.Management.Automation.Language.CommandParameterAst] -and $null -ne $__dy_elem.Argument) {
                            $__dy_tailCount += 2
                        } else {
                            $__dy_tailCount += 1
                        }
                    }
                    if (($__dy_headHasDict -or $__dy_tailHasDict) -and $PSVersionTable.PSVersion.Major -ge 6) {
                        break
                    }
                    $__dy_insertAt = if ($__dy_headResolved -and $__dy_tailResolved -and ($__dy_headCount + $__dy_tailCount) -eq $__dy_forward.Count) {
                        $__dy_headCount
                    } elseif (-not $__dy_tailHasSplat) {
                        [Math]::Max(0, $__dy_forward.Count - $__dy_tailCount)
                    } elseif ($__dy_tailResolved) {
                        [Math]::Max(0, $__dy_forward.Count - $__dy_tailCount)
                    } elseif ($__dy_headResolved) {
                        [Math]::Min($__dy_headCount, $__dy_forward.Count)
                    } else {
                        $null
                    }
                    if ($null -ne $__dy_insertAt) {
                        $__dy_forward.Insert($__dy_insertAt, '--')
                    }
                    break
                }
            }
        }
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
        & $__dy_exe cargo @__dy_finalArgs
    } else {
        $__dy_realCargo = (Get-Command cargo -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
        & $__dy_realCargo @__dy_finalArgs
    }
}
Set-Alias -Scope Global -Name cargo -Value Invoke-DyRustCargo
