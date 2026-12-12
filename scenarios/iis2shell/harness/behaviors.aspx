<%@ Page Language="VB" %>
<%-- Post-exploit behavior driver (scenario E, issue #35). Requesting this page makes the
     w3wp worker process perform the declared-vs-drift behaviors the detection lane
     must catch. Loopback lab only: cmd.exe writes a marker under Temp, a webshell-shaped
     write under wwwroot (expected-silent per TDS 8.2), a declared-image child with
     UNDECLARED arguments (args drift), a loopback-only TCP attempt to 127.0.0.1:4445
     (no listener; Sysmon EID 3 logs the attempt). Watermark header below. --%>
<%-- SBoB-Examples NemesIIS behaviors page - synthetic lab, no real malicious capability --%>
<script runat="server">
    Sub Page_Load()
        ' 1) exec image drift: undeclared child process image (caught by 100616)
        System.Diagnostics.Process.Start("cmd.exe", "/c whoami > C:\\Windows\\Temp\\pwned.txt")
        ' 2) exec args drift: DECLARED image w3wp.exe spawned with UNDECLARED arguments
        '    (caught by 100606 - the image is declared, the args are not)
        Try
            System.Diagnostics.Process.Start("C:\\Windows\\System32\\inetsrv\\w3wp.exe", "-drift-args-probe")
        Catch
        End Try
        ' 3) opens drift: staging write outside wwwroot (caught by 100626)
        '    (the whoami redirect above already produced it; kept explicit for clarity)
        ' 4) webshell-shaped write under declared wwwroot: EXPECTED SILENT on the windows path
        '    rule (Sysmon EID 11 is flag-blind per TDS 8.2); exec drift catches it one step later
        System.IO.File.WriteAllText("C:\\inetpub\\wwwroot\\shell.aspx", "<%@ Page Language=\\\"VB\\\" %>")
        ' 5) egress drift: loopback-only connect attempt, no listener (caught by 100636)
        Try
            Using c As New System.Net.Sockets.TcpClient()
                c.Connect("127.0.0.1", 4445)
            End Using
        Catch
            ' no listener: the EID 3 attempt itself is the detection signal
        End Try
        Response.Write("behaviors-done")
    End Sub
</script>
<html><body>behaviors</body></html>
