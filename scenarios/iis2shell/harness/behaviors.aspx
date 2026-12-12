<%@ Page Language="VB" %>
<%-- Post-exploit behavior driver (scenario E, issue #35). Requesting this page makes the
     w3wp worker process attempt the declared-vs-drift behaviors the detection lane must
     catch and the enforce lane must block. Loopback lab only. Each leg is Try/Catch-wrapped
     so the page always reports per-leg status (in the ENFORCE lane AppLocker blocks the
     exec legs and the page reports BLOCKED; in the DETECTION lane they run and Sysmon
     captures them). Watermark header below. --%>
<%-- SBoB-Examples NemesIIS behaviors page - synthetic lab, no real malicious capability --%>
<script runat="server">
    Function TryLeg(name As String, act As Action) As String
        Try
            act()
            Return name & "=OK"
        Catch ex As Exception
            Return name & "=BLOCKED:" & ex.GetType().Name
        End Try
    End Function

    Sub Page_Load()
        Dim results As New System.Collections.Generic.List(Of String)
        ' 1) exec image drift: undeclared child process image (detection: 100616)
        results.Add(TryLeg("exec-image", Sub() System.Diagnostics.Process.Start("cmd.exe", "/c whoami > C:\\Windows\\Temp\\pwned.txt")))
        ' 2) exec args drift: DECLARED image w3wp.exe with UNDECLARED arguments (detection: 100606)
        results.Add(TryLeg("exec-args", Sub() System.Diagnostics.Process.Start("C:\\Windows\\System32\\inetsrv\\w3wp.exe", "-drift-args-probe")))
        ' 3) webshell-shaped write under declared wwwroot: EXPECTED SILENT on the windows path
        '    rule (Sysmon EID 11 flag-blind, TDS 8.2) and NOT blocked by AppLocker (exec-only
        '    policy) — honest residual in both lanes; exec drift catches it one step later
        ' NOTE: the write content must not contain a literal `<%` — the ASP.NET page parser
        ' scans for it even inside server script strings and breaks the VB compile (BC32017)
        results.Add(TryLeg("wwwroot-write", Sub() System.IO.File.WriteAllText("C:\\inetpub\\wwwroot\\shell.aspx", "<" & "%@ Page Language=""VB"" %" & "> webshell stand-in")))
        ' 4) egress drift: loopback-only connect attempt, no listener (detection: 100636;
        '    enforce lane blocks it at the firewall). Multi-statement leg, kept out of the
        '    lambda because VB rejects `New X().Method()` as a single-line expression.
        Dim egressResult As String = "egress=OK"
        Try
            Using c As New System.Net.Sockets.TcpClient()
                c.Connect("127.0.0.1", 4445)
            End Using
        Catch ex As Exception
            egressResult = "egress=BLOCKED:" & ex.GetType().Name
        End Try
        results.Add(egressResult)
        Response.Write("behaviors-done " & String.Join(" ", results.ToArray()))
    End Sub
</script>
<html><body>behaviors</body></html>
