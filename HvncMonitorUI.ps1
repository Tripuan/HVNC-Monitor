#requires -Version 5.1
<#
.SYNOPSIS
    Anti-HVNC Monitor - live window showing PC health, hidden desktops, and which programs use
    port 443 and remote-access ports. Green = trusted, Orange = unknown, Red = suspicious.

.EXAMPLE
    Double-click "Start Anti-HVNC Monitor.cmd"   (asks for Administrator, recommended)
.EXAMPLE
    powershell -STA -ExecutionPolicy Bypass -File .\HvncMonitorUI.ps1
#>
param(
    [ValidateRange(1, 60)][int]$IntervalSeconds = 3,
    [switch]$Elevate,
    [string]$SelfTestScreenshot,
    [int]$SelfTestSeconds = 0,
    [int]$SelfTestTab = 0
)

$ErrorActionPreference = 'Continue'
$here = $PSScriptRoot
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

function Start-Self([switch]$AsAdmin) {
    $argList = @('-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden',
                 '-File', "`"$PSCommandPath`"", '-IntervalSeconds', $IntervalSeconds)
    if ($AsAdmin) { Start-Process powershell.exe -Verb RunAs -WindowStyle Hidden -ArgumentList $argList -ErrorAction Stop }
    else { Start-Process powershell.exe -WindowStyle Hidden -ArgumentList $argList -ErrorAction Stop }
}

if ($Elevate -and -not $isAdmin) {
    try { Start-Self -AsAdmin; return } catch { }   # UAC declined: continue without admin
}
if ([Threading.Thread]::CurrentThread.ApartmentState -ne 'STA') { Start-Self; return }

Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
. (Join-Path $here 'HvncEngine.ps1')

# ---------------------------------------------------------------------------
# Window layout
# ---------------------------------------------------------------------------
$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Anti-HVNC Monitor" Height="860" Width="1380" MinWidth="1000" MinHeight="640"
        Background="#0D1117" Foreground="#E6EDF3" FontFamily="Segoe UI" FontSize="13"
        WindowStartupLocation="CenterScreen">
  <Window.Resources>
    <SolidColorBrush x:Key="PanelBg" Color="#161B22"/>
    <SolidColorBrush x:Key="LineBr" Color="#30363D"/>
    <SolidColorBrush x:Key="MutedBr" Color="#8B949E"/>

    <Style TargetType="Button">
      <Setter Property="Background" Value="#21262D"/>
      <Setter Property="Foreground" Value="#E6EDF3"/>
      <Setter Property="BorderBrush" Value="#3D444D"/>
      <Setter Property="Padding" Value="12,6"/>
      <Setter Property="Margin" Value="6,0,0,0"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="b" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                    BorderThickness="1" CornerRadius="6" Padding="{TemplateBinding Padding}">
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="b" Property="Background" Value="#30363D"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.4"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="BannerButton" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
      <Setter Property="Background" Value="#33000000"/>
      <Setter Property="BorderBrush" Value="#55FFFFFF"/>
      <Setter Property="Foreground" Value="White"/>
    </Style>

    <Style TargetType="CheckBox">
      <Setter Property="Foreground" Value="#E6EDF3"/>
      <Setter Property="VerticalAlignment" Value="Center"/>
      <Setter Property="Margin" Value="14,0,0,0"/>
    </Style>

    <Style TargetType="TextBox">
      <Setter Property="Background" Value="#0D1117"/>
      <Setter Property="Foreground" Value="#E6EDF3"/>
      <Setter Property="BorderBrush" Value="#3D444D"/>
      <Setter Property="CaretBrush" Value="#E6EDF3"/>
      <Setter Property="Padding" Value="6,4"/>
    </Style>

    <Style TargetType="TabControl">
      <Setter Property="Background" Value="#161B22"/>
      <Setter Property="BorderBrush" Value="#30363D"/>
      <Setter Property="Padding" Value="0"/>
    </Style>
    <Style TargetType="TabItem">
      <Setter Property="Foreground" Value="#E6EDF3"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="TabItem">
            <Border x:Name="bd" Padding="16,8" Margin="0,0,4,0" CornerRadius="6,6,0,0"
                    Background="Transparent" BorderThickness="0,0,0,2" BorderBrush="Transparent">
              <ContentPresenter ContentSource="Header" TextElement.FontWeight="SemiBold"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="bd" Property="Background" Value="#1C2128"/></Trigger>
              <Trigger Property="IsSelected" Value="True">
                <Setter TargetName="bd" Property="Background" Value="#161B22"/>
                <Setter TargetName="bd" Property="BorderBrush" Value="#58A6FF"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style TargetType="DataGrid">
      <Setter Property="Background" Value="#161B22"/>
      <Setter Property="Foreground" Value="#E6EDF3"/>
      <Setter Property="BorderThickness" Value="0"/>
      <Setter Property="RowBackground" Value="Transparent"/>
      <Setter Property="AlternatingRowBackground" Value="Transparent"/>
      <Setter Property="GridLinesVisibility" Value="Horizontal"/>
      <Setter Property="HorizontalGridLinesBrush" Value="#21262D"/>
      <Setter Property="HeadersVisibility" Value="Column"/>
      <Setter Property="AutoGenerateColumns" Value="False"/>
      <Setter Property="IsReadOnly" Value="True"/>
      <Setter Property="CanUserAddRows" Value="False"/>
      <Setter Property="CanUserResizeRows" Value="False"/>
      <Setter Property="SelectionMode" Value="Single"/>
      <Setter Property="SelectionUnit" Value="FullRow"/>
      <Setter Property="EnableRowVirtualization" Value="True"/>
    </Style>
    <Style TargetType="DataGridColumnHeader">
      <Setter Property="Background" Value="#0D1117"/>
      <Setter Property="Foreground" Value="#8B949E"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Padding" Value="8,7"/>
      <Setter Property="BorderBrush" Value="#30363D"/>
      <Setter Property="BorderThickness" Value="0,0,1,1"/>
    </Style>
    <Style TargetType="DataGridCell">
      <Setter Property="BorderThickness" Value="0"/>
      <Setter Property="Padding" Value="8,6"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="DataGridCell">
            <Border Padding="{TemplateBinding Padding}" Background="Transparent">
              <ContentPresenter VerticalAlignment="Center"/>
            </Border>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
      <Style.Triggers>
        <Trigger Property="IsSelected" Value="True"><Setter Property="Foreground" Value="White"/></Trigger>
      </Style.Triggers>
    </Style>
    <Style TargetType="DataGridRow">
      <Setter Property="Background" Value="Transparent"/>
      <Style.Triggers>
        <DataTrigger Binding="{Binding Level}" Value="Red"><Setter Property="Background" Value="#3D1418"/></DataTrigger>
        <DataTrigger Binding="{Binding Level}" Value="Orange"><Setter Property="Background" Value="#33240D"/></DataTrigger>
        <DataTrigger Binding="{Binding Level}" Value="Green"><Setter Property="Background" Value="#0F1F16"/></DataTrigger>
        <DataTrigger Binding="{Binding Level}" Value="Gray"><Setter Property="Background" Value="#181C22"/></DataTrigger>
        <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="#1F2A37"/></Trigger>
        <Trigger Property="IsSelected" Value="True"><Setter Property="Background" Value="#1F3A5F"/></Trigger>
      </Style.Triggers>
    </Style>

    <DataTemplate x:Key="LevelPill">
      <Border CornerRadius="10" Padding="9,2" HorizontalAlignment="Left">
        <Border.Style>
          <Style TargetType="Border">
            <Setter Property="Background" Value="#6E7681"/>
            <Style.Triggers>
              <DataTrigger Binding="{Binding Level}" Value="Red"><Setter Property="Background" Value="#DA3633"/></DataTrigger>
              <DataTrigger Binding="{Binding Level}" Value="Orange"><Setter Property="Background" Value="#C2700C"/></DataTrigger>
              <DataTrigger Binding="{Binding Level}" Value="Green"><Setter Property="Background" Value="#238636"/></DataTrigger>
            </Style.Triggers>
          </Style>
        </Border.Style>
        <TextBlock Text="{Binding LevelText}" Foreground="White" FontSize="11" FontWeight="Bold"/>
      </Border>
    </DataTemplate>

    <Style x:Key="Tile" TargetType="Border">
      <Setter Property="Background" Value="#161B22"/>
      <Setter Property="CornerRadius" Value="10"/>
      <Setter Property="Padding" Value="16,12"/>
      <Setter Property="Margin" Value="0,0,10,0"/>
      <Setter Property="BorderThickness" Value="0,4,0,0"/>
      <Setter Property="BorderBrush" Value="#30363D"/>
    </Style>
    <Style x:Key="TileNum" TargetType="TextBlock">
      <Setter Property="FontSize" Value="30"/>
      <Setter Property="FontWeight" Value="Bold"/>
      <Setter Property="Text" Value="-"/>
    </Style>
    <Style x:Key="TileLabel" TargetType="TextBlock">
      <Setter Property="FontSize" Value="13"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Foreground" Value="#E6EDF3"/>
    </Style>
    <Style x:Key="TileSub" TargetType="TextBlock">
      <Setter Property="FontSize" Value="11.5"/>
      <Setter Property="Foreground" Value="#8B949E"/>
      <Setter Property="TextWrapping" Value="Wrap"/>
      <Setter Property="Margin" Value="0,3,0,0"/>
    </Style>
    <Style x:Key="LegendDot" TargetType="Ellipse">
      <Setter Property="Width" Value="10"/><Setter Property="Height" Value="10"/>
      <Setter Property="Margin" Value="14,0,6,0"/><Setter Property="VerticalAlignment" Value="Center"/>
    </Style>
    <Style x:Key="H2" TargetType="TextBlock">
      <Setter Property="FontSize" Value="15"/><Setter Property="FontWeight" Value="Bold"/>
      <Setter Property="Margin" Value="0,16,0,6"/>
    </Style>
    <Style x:Key="Para" TargetType="TextBlock">
      <Setter Property="TextWrapping" Value="Wrap"/><Setter Property="Foreground" Value="#C9D1D9"/>
      <Setter Property="Margin" Value="0,0,0,6"/><Setter Property="LineHeight" Value="19"/>
    </Style>
  </Window.Resources>

  <Grid Margin="16">
    <Grid.RowDefinitions>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="*"/>
      <RowDefinition Height="Auto"/>
    </Grid.RowDefinitions>

    <!-- Health banner -->
    <Border Grid.Row="0" CornerRadius="12" Padding="22,16">
      <Border.Background>
        <LinearGradientBrush StartPoint="0,0" EndPoint="1,1">
          <GradientStop x:Name="G1" Color="#1F2937" Offset="0"/>
          <GradientStop x:Name="G2" Color="#374151" Offset="1"/>
        </LinearGradientBrush>
      </Border.Background>
      <Grid>
        <Grid.ColumnDefinitions>
          <ColumnDefinition Width="Auto"/>
          <ColumnDefinition Width="*"/>
          <ColumnDefinition Width="Auto"/>
        </Grid.ColumnDefinitions>
        <Border Width="58" Height="58" CornerRadius="29" Background="#33FFFFFF" Margin="0,0,18,0" VerticalAlignment="Center">
          <TextBlock x:Name="HealthIcon" Text="..." FontSize="28" FontWeight="Bold" Foreground="White"
                     HorizontalAlignment="Center" VerticalAlignment="Center"/>
        </Border>
        <StackPanel Grid.Column="1" VerticalAlignment="Center">
          <TextBlock x:Name="HealthTitle" Text="Scanning your PC..." FontSize="24" FontWeight="Bold" Foreground="White"/>
          <TextBlock x:Name="HealthSub" Foreground="#F0F6FC" Opacity="0.92" TextWrapping="Wrap" Margin="0,4,0,0"
                     Text="The first scan checks every running program and can take up to a minute."/>
        </StackPanel>
        <StackPanel Grid.Column="2" Orientation="Horizontal" VerticalAlignment="Center">
          <Button x:Name="BtnAdmin" Style="{StaticResource BannerButton}" Content="Restart as Administrator"
                  ToolTip="Administrator rights let the monitor check system and elevated programs too."/>
          <Button x:Name="BtnScan" Style="{StaticResource BannerButton}" Content="Scan now"/>
          <Button x:Name="BtnPause" Style="{StaticResource BannerButton}" Content="Pause"/>
          <Button x:Name="BtnExport" Style="{StaticResource BannerButton}" Content="Export report"/>
          <Button x:Name="BtnLogs" Style="{StaticResource BannerButton}" Content="Logs"/>
        </StackPanel>
      </Grid>
    </Border>

    <!-- Tiles -->
    <UniformGrid Grid.Row="1" Columns="6" Margin="0,14,-10,0">
      <Border x:Name="T1" Style="{StaticResource Tile}"><StackPanel>
        <TextBlock x:Name="T1N" Style="{StaticResource TileNum}"/>
        <TextBlock Style="{StaticResource TileLabel}" Text="Hidden desktops"/>
        <TextBlock x:Name="T1S" Style="{StaticResource TileSub}" Text="CreateDesktop / SetThreadDesktop"/></StackPanel></Border>
      <Border x:Name="T2" Style="{StaticResource Tile}"><StackPanel>
        <TextBlock x:Name="T2N" Style="{StaticResource TileNum}"/>
        <TextBlock Style="{StaticResource TileLabel}" Text="Suspicious"/>
        <TextBlock x:Name="T2S" Style="{StaticResource TileSub}" Text="HVNC / RAT behaviour"/></StackPanel></Border>
      <Border x:Name="T3" Style="{StaticResource Tile}"><StackPanel>
        <TextBlock x:Name="T3N" Style="{StaticResource TileNum}"/>
        <TextBlock Style="{StaticResource TileLabel}" Text="Unknown programs"/>
        <TextBlock x:Name="T3S" Style="{StaticResource TileSub}" Text="unsigned / not recognised"/></StackPanel></Border>
      <Border x:Name="T4" Style="{StaticResource Tile}"><StackPanel>
        <TextBlock x:Name="T4N" Style="{StaticResource TileNum}"/>
        <TextBlock Style="{StaticResource TileLabel}" Text="Port 443 connections"/>
        <TextBlock x:Name="T4S" Style="{StaticResource TileSub}" Text="HTTPS in / out"/></StackPanel></Border>
      <Border x:Name="T5" Style="{StaticResource Tile}"><StackPanel>
        <TextBlock x:Name="T5N" Style="{StaticResource TileNum}"/>
        <TextBlock Style="{StaticResource TileLabel}" Text="Remote-access ports"/>
        <TextBlock x:Name="T5S" Style="{StaticResource TileSub}" Text="RDP, VNC, AnyDesk, RAT ports"/></StackPanel></Border>
      <Border x:Name="T6" Style="{StaticResource Tile}"><StackPanel>
        <TextBlock x:Name="T6N" Style="{StaticResource TileNum}"/>
        <TextBlock Style="{StaticResource TileLabel}" Text="Not verified"/>
        <TextBlock x:Name="T6S" Style="{StaticResource TileSub}" Text="need Administrator"/></StackPanel></Border>
    </UniformGrid>

    <!-- Toolbar -->
    <DockPanel Grid.Row="2" Margin="0,14,0,8" LastChildFill="False">
      <TextBlock Text="Search" VerticalAlignment="Center" Foreground="#8B949E" Margin="0,0,8,0"/>
      <TextBox x:Name="SearchBox" Width="260" ToolTip="Filter by program, PID, address, host, signer or reason"/>
      <CheckBox x:Name="OnlyProblems" Content="Hide trusted (green)"/>
      <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Center">
        <Ellipse Style="{StaticResource LegendDot}" Fill="#238636"/><TextBlock Text="Trusted" Foreground="#8B949E"/>
        <Ellipse Style="{StaticResource LegendDot}" Fill="#C2700C"/><TextBlock Text="Unknown / untrusted" Foreground="#8B949E"/>
        <Ellipse Style="{StaticResource LegendDot}" Fill="#DA3633"/><TextBlock Text="Suspicious" Foreground="#8B949E"/>
        <Ellipse Style="{StaticResource LegendDot}" Fill="#6E7681"/><TextBlock Text="Not verified" Foreground="#8B949E"/>
      </StackPanel>
    </DockPanel>

    <!-- Main area -->
    <Grid Grid.Row="3">
      <Grid.ColumnDefinitions>
        <ColumnDefinition Width="*"/>
        <ColumnDefinition Width="380"/>
      </Grid.ColumnDefinitions>

      <TabControl x:Name="Tabs" Grid.Column="0">
        <TabItem x:Name="TabNet" Header="Network (443 &amp; remote access)">
          <DataGrid x:Name="GridNet">
            <DataGrid.Columns>
              <DataGridTemplateColumn Header="Status" CellTemplate="{StaticResource LevelPill}" SortMemberPath="LevelRank" Width="112" MinWidth="112"/>
              <DataGridTextColumn Header="Program" Binding="{Binding Process}" Width="140" MinWidth="110"/>
              <DataGridTextColumn Header="PID" Binding="{Binding PidText}" SortMemberPath="Pid" Width="62" MinWidth="62"/>
              <DataGridTextColumn Header="Direction" Binding="{Binding Direction}" Width="84" MinWidth="84"/>
              <DataGridTextColumn Header="Port / service" Binding="{Binding ServiceText}" SortMemberPath="Port" Width="120" MinWidth="100"/>
              <DataGridTextColumn Header="Remote address" Binding="{Binding Remote}" Width="160" MinWidth="130"/>
              <DataGridTextColumn Header="#" Binding="{Binding CountText}" SortMemberPath="Count" Width="46" MinWidth="46"/>
              <DataGridTextColumn Header="Remote host" Binding="{Binding RemoteHost}" Width="130" MinWidth="90"/>
              <DataGridTextColumn Header="Signed by" Binding="{Binding Signer}" Width="130" MinWidth="90"/>
              <DataGridTextColumn Header="Why this colour" Binding="{Binding Summary}" Width="320" MinWidth="200"/>
            </DataGrid.Columns>
          </DataGrid>
        </TabItem>
        <TabItem x:Name="TabProc" Header="Programs">
          <DataGrid x:Name="GridProc">
            <DataGrid.Columns>
              <DataGridTemplateColumn Header="Status" CellTemplate="{StaticResource LevelPill}" SortMemberPath="LevelRank" Width="112" MinWidth="112"/>
              <DataGridTextColumn Header="Program" Binding="{Binding Process}" Width="170" MinWidth="120"/>
              <DataGridTextColumn Header="PID" Binding="{Binding PidText}" SortMemberPath="Pid" Width="62" MinWidth="62"/>
              <DataGridTextColumn Header="Started by" Binding="{Binding Parent}" Width="160" MinWidth="110"/>
              <DataGridTextColumn Header="Signed by" Binding="{Binding Signer}" Width="150" MinWidth="100"/>
              <DataGridTextColumn Header="Why this colour" Binding="{Binding Summary}" Width="360" MinWidth="200"/>
              <DataGridTextColumn Header="Path" Binding="{Binding Path}" Width="400" MinWidth="150"/>
            </DataGrid.Columns>
          </DataGrid>
        </TabItem>
        <TabItem x:Name="TabDesk" Header="Desktops">
          <DataGrid x:Name="GridDesk">
            <DataGrid.Columns>
              <DataGridTemplateColumn Header="Status" CellTemplate="{StaticResource LevelPill}" SortMemberPath="LevelRank" Width="112"/>
              <DataGridTextColumn Header="Desktop" Binding="{Binding Process}" Width="200"/>
              <DataGridTextColumn Header="What it means" Binding="{Binding Summary}" Width="*"/>
            </DataGrid.Columns>
          </DataGrid>
        </TabItem>
        <TabItem x:Name="TabEvents" Header="Alerts timeline">
          <DataGrid x:Name="GridEvents">
            <DataGrid.Columns>
              <DataGridTextColumn Header="Time" Binding="{Binding TimeText}" Width="80"/>
              <DataGridTemplateColumn Header="Level" CellTemplate="{StaticResource LevelPill}" Width="112"/>
              <DataGridTextColumn Header="What happened" Binding="{Binding Message}" Width="*"/>
            </DataGrid.Columns>
          </DataGrid>
        </TabItem>
        <TabItem Header="Guide">
          <ScrollViewer VerticalScrollBarVisibility="Auto" Padding="22,6,22,18">
            <StackPanel MaxWidth="900" HorizontalAlignment="Left">
              <TextBlock Style="{StaticResource H2}" Text="What the colours mean"/>
              <TextBlock Style="{StaticResource Para}"><Run Foreground="#3FB950" FontWeight="Bold" Text="TRUSTED (green)"/><Run Text=" - the program has a valid digital signature (or is a Store app, or you marked it trusted) and nothing unusual was seen."/></TextBlock>
              <TextBlock Style="{StaticResource Para}"><Run Foreground="#E3A33B" FontWeight="Bold" Text="UNKNOWN (orange)"/><Run Text=" - not proof of malware: an unsigned program, a remote-access tool or port in use, an extra Explorer, a browser started from a command prompt. Check whether you recognise it. If you do, select it and press 'Trust this program'."/></TextBlock>
              <TextBlock Style="{StaticResource Para}"><Run Foreground="#F85149" FontWeight="Bold" Text="SUSPICIOUS (red)"/><Run Text=" - matches HVNC or RAT behaviour: a hidden desktop, a program with windows on it, an unsigned program able to create desktops, a browser started by a script host or with remote debugging, a second browser on your profile, a Windows file name in the wrong folder, an injected unsigned DLL, or a known RAT / PureHVNC port."/></TextBlock>
              <TextBlock Style="{StaticResource Para}"><Run Foreground="#8B949E" FontWeight="Bold" Text="UNVERIFIED (gray)"/><Run Text=" - the program file could not be read, usually a system or elevated process. Restart as Administrator to check these."/></TextBlock>

              <TextBlock Style="{StaticResource H2}" Text="If you see RED"/>
              <TextBlock Style="{StaticResource Para}" Text="1. Disconnect the PC from the internet (unplug the cable / turn off Wi-Fi)."/>
              <TextBlock Style="{StaticResource Para}" Text="2. Select the red row and press 'Export report' so you keep the evidence; 'Check on VirusTotal' shows what antivirus engines think of the file."/>
              <TextBlock Style="{StaticResource Para}" Text="3. From a DIFFERENT, clean device change your passwords - banking and e-mail first - and sign out of all sessions. HVNC is used to act inside your already-logged-in browser."/>
              <TextBlock Style="{StaticResource Para}" Text="4. Run Microsoft Defender Offline scan (Windows Security > Virus &amp; threat protection > Scan options), then a second opinion scanner."/>

              <TextBlock Style="{StaticResource H2}" Text="How HVNC works (short)"/>
              <TextBlock Style="{StaticResource Para}" Text="Malware calls CreateDesktop to make an invisible second desktop, then SetThreadDesktop to move its threads onto it. It starts Explorer and your browser there - often with a copy of your browser profile, or your real one - and streams that hidden desktop to the attacker. Everything happens from your PC, your IP and your logged-in sessions, so banks see a normal login. The traffic usually travels over port 443 to look like normal HTTPS. HVNC is a module inside families such as TrickBot, WarzoneRAT, LOBSHOT, PureRAT (PureHVNC), VenomRAT and GlassWorm (MITRE ATT&amp;CK T1564.003 Hidden Window)."/>

              <TextBlock Style="{StaticResource H2}" Text="Ports this monitor watches"/>
              <TextBlock x:Name="GuidePorts" Style="{StaticResource Para}" FontFamily="Consolas"/>

              <TextBlock Style="{StaticResource H2}" Text="Limits"/>
              <TextBlock Style="{StaticResource Para}" Text="Checks run every few seconds rather than hooking every API call (that needs a kernel driver / EDR). HVNC keeps its desktop open for the whole session, so this still catches it. Only desktops in your own Windows session are visible. Host names come from the Windows DNS cache; Chrome resolves names itself, so many show only 'Internet'."/>
            </StackPanel>
          </ScrollViewer>
        </TabItem>
      </TabControl>

      <!-- Details panel -->
      <Border Grid.Column="1" Margin="12,0,0,0" Background="#161B22" CornerRadius="10" Padding="14" BorderBrush="#30363D" BorderThickness="1">
        <DockPanel>
          <TextBlock DockPanel.Dock="Top" Text="Details" FontSize="15" FontWeight="Bold" Margin="0,0,0,8"/>
          <WrapPanel DockPanel.Dock="Bottom" Margin="-6,10,0,0">
            <Button x:Name="BtnOpen" Content="Open file location" Margin="6,6,0,0"/>
            <Button x:Name="BtnVT" Content="Check on VirusTotal" Margin="6,6,0,0"
                    ToolTip="Opens virustotal.com with the file's SHA-256 hash (only the hash is sent, not the file)."/>
            <Button x:Name="BtnTrust" Content="Trust this program" Margin="6,6,0,0"
                    ToolTip="Mark this exact file (by SHA-256) as trusted. If the file ever changes it becomes untrusted again."/>
            <Button x:Name="BtnCopy" Content="Copy details" Margin="6,6,0,0"/>
            <Button x:Name="BtnKill" Content="End process" Margin="6,6,0,0" Background="#5A1D1D" BorderBrush="#8E2A2A"/>
          </WrapPanel>
          <TextBox x:Name="DetailsBox" IsReadOnly="True" TextWrapping="Wrap" VerticalScrollBarVisibility="Auto"
                   FontFamily="Consolas" FontSize="12" BorderThickness="0" Background="#0D1117" Padding="10"
                   Text="Select a row to see why it got its colour."/>
        </DockPanel>
      </Border>
    </Grid>

    <TextBlock x:Name="StatusText" Grid.Row="4" Margin="2,10,0,0" Foreground="#8B949E" Text="Starting..."/>
  </Grid>
</Window>
'@

$window = [Windows.Markup.XamlReader]::Parse($xaml)
$ui = @{}
foreach ($n in 'G1', 'G2', 'HealthIcon', 'HealthTitle', 'HealthSub', 'BtnAdmin', 'BtnScan', 'BtnPause', 'BtnExport', 'BtnLogs',
               'T1', 'T1N', 'T1S', 'T2', 'T2N', 'T2S', 'T3', 'T3N', 'T3S', 'T4', 'T4N', 'T4S', 'T5', 'T5N', 'T5S', 'T6', 'T6N', 'T6S',
               'SearchBox', 'OnlyProblems', 'Tabs', 'TabNet', 'TabProc', 'TabDesk', 'TabEvents',
               'GridNet', 'GridProc', 'GridDesk', 'GridEvents', 'GuidePorts',
               'BtnOpen', 'BtnVT', 'BtnTrust', 'BtnCopy', 'BtnKill', 'DetailsBox', 'StatusText') {
    $ui[$n] = $window.FindName($n)
}

# Guide: port list from the engine table
$portLines = $script:HvncPorts.GetEnumerator() | Group-Object { $_.Value.Name } | ForEach-Object {
    $ports = ($_.Group | ForEach-Object { $_.Key } | Sort-Object) -join ', '
    $kind = $_.Group[0].Value.Kind
    $color = switch ($kind) { 'Malware' { 'always red' } 'Rat' { 'red if program untrusted' } 'Remote' { 'orange' } default { 'colour of the program' } }
    '{0,-30} {1,-22} {2}' -f $_.Name, $ports, $color
} | Sort-Object
$ui.GuidePorts.Text = ($portLines -join "`n")

if ($isAdmin) { $ui.BtnAdmin.Visibility = 'Collapsed' }

# ---------------------------------------------------------------------------
# Data binding
# ---------------------------------------------------------------------------
$colNet  = New-Object 'System.Collections.ObjectModel.ObservableCollection[Hvnc.Item]'
$colProc = New-Object 'System.Collections.ObjectModel.ObservableCollection[Hvnc.Item]'
$colDesk = New-Object 'System.Collections.ObjectModel.ObservableCollection[Hvnc.Item]'
$colEvt  = New-Object 'System.Collections.ObjectModel.ObservableCollection[Hvnc.EventItem]'

$script:FilterText = ''
$script:OnlyProblems = $false
$filter = [Predicate[object]] {
    param($o)
    if ($script:OnlyProblems -and ($o.Level -eq 'Green')) { return $false }
    $t = $script:FilterText
    if (-not $t) { return $true }
    foreach ($v in @($o.Process, $o.Path, $o.Signer, $o.Remote, $o.RemoteHost, $o.ServiceText, $o.Summary, $o.PidText, $o.Message, $o.Parent)) {
        if ($v -and ([string]$v).IndexOf($t, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true }
    }
    return $false
}
function Set-View($Collection, $Grid, [switch]$NoSort) {
    $v = [Windows.Data.CollectionViewSource]::GetDefaultView($Collection)
    if (-not $NoSort) {
        $v.SortDescriptions.Add((New-Object ComponentModel.SortDescription 'LevelRank', 'Ascending'))
        $v.SortDescriptions.Add((New-Object ComponentModel.SortDescription 'Process', 'Ascending'))
    }
    $v.Filter = $filter
    $Grid.ItemsSource = $Collection
    return $v
}
$views = @(
    (Set-View $colNet $ui.GridNet),
    (Set-View $colProc $ui.GridProc),
    (Set-View $colDesk $ui.GridDesk),
    (Set-View $colEvt $ui.GridEvents -NoSort)
)
function Update-Filters { foreach ($v in $views) { $v.Refresh() } }

# ---------------------------------------------------------------------------
# Background scanner
# ---------------------------------------------------------------------------
$sync = [hashtable]::Synchronized(@{ Snapshot = $null; Version = 0; Paused = $false; Stop = $false; ScanNow = $false; Error = $null; Interval = $IntervalSeconds })
$rs = [runspacefactory]::CreateRunspace()
$rs.Open()
$rs.SessionStateProxy.SetVariable('sync', $sync)
$rs.SessionStateProxy.SetVariable('enginePath', (Join-Path $here 'HvncEngine.ps1'))
$scanner = [powershell]::Create()
$scanner.Runspace = $rs
[void]$scanner.AddScript({
    . $enginePath
    while (-not $sync.Stop) {
        if (-not $sync.Paused -or $sync.ScanNow) {
            $sync.ScanNow = $false
            try {
                $snap = Invoke-HvncScan
                $sync.Snapshot = $snap
                $sync.Error = $null
                $sync.Version++
            } catch { $sync.Error = $_.ToString() }
        }
        $end = (Get-Date).AddSeconds($sync.Interval)
        while ((Get-Date) -lt $end -and -not $sync.Stop -and -not $sync.ScanNow) { Start-Sleep -Milliseconds 200 }
    }
})
$scanHandle = $scanner.BeginInvoke()

# ---------------------------------------------------------------------------
# UI updates
# ---------------------------------------------------------------------------
$conv = New-Object Windows.Media.BrushConverter
function Get-Brush([string]$Hex) { $conv.ConvertFromString($Hex) }
$levelHex = @{ Red = '#F85149'; Orange = '#E3A33B'; Green = '#3FB950'; Gray = '#8B949E' }

function Set-Tile([string]$Id, $Value, [string]$Level, [string]$Sub) {
    $ui["${Id}N"].Text = [string]$Value
    $ui["${Id}N"].Foreground = Get-Brush $levelHex[$Level]
    $ui[$Id].BorderBrush = Get-Brush $levelHex[$Level]
    if ($Sub) { $ui["${Id}S"].Text = $Sub }
}

$script:LastVersion = 0
$script:SelKey = $null
$script:Selected = $null
$script:LastSnap = $null

function Set-Selected($Item) {
    $script:Selected = $Item
    if (-not $Item) { return }
    if ($Item -is [Hvnc.Item]) { $script:SelKey = $Item.Key; $ui.DetailsBox.Text = $Item.Details }
    else { $script:SelKey = $null; $ui.DetailsBox.Text = ('{0}  {1}' -f $Item.TimeText, $Item.LevelText) + "`r`n`r`n" + $Item.Message }
    $hasPath = ($Item -is [Hvnc.Item]) -and $Item.Path
    $ui.BtnOpen.IsEnabled = [bool]$hasPath
    $ui.BtnVT.IsEnabled = [bool]$hasPath
    $ui.BtnTrust.IsEnabled = [bool]$hasPath
    $ui.BtnKill.IsEnabled = ($Item -is [Hvnc.Item]) -and $Item.Pid -gt 4
    if ($hasPath -and $Item.Signer -like 'Trusted by you*') { $ui.BtnTrust.Content = 'Remove trust' } else { $ui.BtnTrust.Content = 'Trust this program' }
}

function Restore-Selection {
    if (-not $script:SelKey) { return }
    foreach ($pair in @(@($ui.GridNet, $colNet), @($ui.GridProc, $colProc), @($ui.GridDesk, $colDesk))) {
        $grid = $pair[0]; $col = $pair[1]
        if (-not $grid.IsVisible) { continue }
        $cur = $grid.SelectedItem
        if ($cur -and $cur.Key -eq $script:SelKey) { $ui.DetailsBox.Text = $cur.Details; return }
        $found = [Hvnc.Ui]::Find($col, $script:SelKey)
        if ($found) { $grid.SelectedItem = $found }
    }
}

function Update-Ui($Snap) {
    $script:LastSnap = $Snap
    [Hvnc.Ui]::Sync($colNet, $Snap.Connections)
    [Hvnc.Ui]::Sync($colProc, $Snap.Processes)
    [Hvnc.Ui]::Sync($colDesk, $Snap.Desktops)
    if ($Snap.Events.Count -gt 0) { [Hvnc.Ui]::Prepend($colEvt, $Snap.Events, 2000) }
    Restore-Selection

    switch ($Snap.Health) {
        'Red'    { $c1 = '#7F1D1D'; $c2 = '#DC2626'; $icon = '!' }
        'Orange' { $c1 = '#78350F'; $c2 = '#D97706'; $icon = '?' }
        default  { $c1 = '#14532D'; $c2 = '#16A34A'; $icon = 'OK' }
    }
    $ui.G1.Color = [Windows.Media.ColorConverter]::ConvertFromString($c1)
    $ui.G2.Color = [Windows.Media.ColorConverter]::ConvertFromString($c2)
    $ui.HealthIcon.Text = $icon
    $ui.HealthIcon.FontSize = $(if ($icon -eq 'OK') { 20 } else { 30 })
    $ui.HealthTitle.Text = $Snap.Headline
    $ui.HealthSub.Text = $Snap.Subline
    $window.Title = 'Anti-HVNC Monitor - ' + $Snap.Headline

    # tiles
    if ($Snap.HiddenDesktops -gt 0) { Set-Tile 'T1' $Snap.HiddenDesktops 'Red' 'HVNC sign - see the Desktops tab' }
    else { Set-Tile 'T1' 0 'Green' 'only normal desktops' }

    $red = $Snap.ProcRed + $Snap.ConnRed
    Set-Tile 'T2' $red $(if ($red -gt 0) { 'Red' } else { 'Green' }) ('{0} programs, {1} connections' -f $Snap.ProcRed, $Snap.ConnRed)

    Set-Tile 'T3' $Snap.ProcOrange $(if ($Snap.ProcOrange -gt 0) { 'Orange' } else { 'Green' }) ('{0} trusted programs running' -f $Snap.ProcGreen)

    $l443 = 'Green'; if ($Snap.Web443Orange -gt 0) { $l443 = 'Orange' }; if ($Snap.Web443Red -gt 0) { $l443 = 'Red' }
    Set-Tile 'T4' $Snap.Web443 $l443 ('{0} trusted, {1} unknown, {2} suspicious' -f $Snap.Web443Trusted, $Snap.Web443Orange, $Snap.Web443Red)

    $remRed = @($Snap.Connections | Where-Object { ($_.Kind -eq 'Rat' -or $_.Kind -eq 'Malware' -or $_.Kind -eq 'Remote') -and $_.Level -eq 'Red' }).Count
    $lrem = 'Green'; if ($Snap.RemoteAccess -gt 0) { $lrem = 'Orange' }; if ($remRed -gt 0) { $lrem = 'Red' }
    Set-Tile 'T5' $Snap.RemoteAccess $lrem $(if ($Snap.RemoteAccess -gt 0) { 'open or active - see Network tab' } else { 'none open or active' })

    Set-Tile 'T6' $Snap.ProcGray 'Gray' $(if ($Snap.IsAdmin) { 'protected system processes' } else { 'restart as Administrator to check' })

    $ui.StatusText.Text = 'Last scan {0:HH:mm:ss} ({1:n1} s)   |   refresh every {2} s   |   Administrator: {3}   |   {4} programs, {5} watched connections   |   log: {6}' -f `
        $Snap.Time, ($Snap.ScanMs / 1000), $sync.Interval, $(if ($Snap.IsAdmin) { 'yes' } else { 'no' }),
        $Snap.Processes.Count, $Snap.Connections.Count, (Join-Path $here 'logs')

    # sound + jump to timeline on new red events
    $newRed = @($Snap.Events | Where-Object { $_.Level -eq 'Red' })
    if ($newRed.Count -gt 0) {
        [System.Media.SystemSounds]::Exclamation.Play()
        if (-not $Snap.First) { $window.Activate() | Out-Null }
    }
}

$timer = New-Object Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromMilliseconds(400)
$timer.Add_Tick({
    if ($sync.Error) { $ui.StatusText.Text = 'Scan error: ' + $sync.Error }
    if ($sync.Version -ne $script:LastVersion -and $sync.Snapshot) {
        $script:LastVersion = $sync.Version
        try { Update-Ui $sync.Snapshot } catch { $ui.StatusText.Text = 'UI error: ' + $_.ToString() }
    }
})
$timer.Start()

# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------
foreach ($g in @($ui.GridNet, $ui.GridProc, $ui.GridDesk, $ui.GridEvents)) {
    $g.Add_SelectionChanged({ param($s, $e) if ($s.SelectedItem) { Set-Selected $s.SelectedItem } })
}
$ui.SearchBox.Add_TextChanged({ $script:FilterText = $ui.SearchBox.Text.Trim(); Update-Filters })
$ui.OnlyProblems.Add_Click({ $script:OnlyProblems = [bool]$ui.OnlyProblems.IsChecked; Update-Filters })

$ui.BtnScan.Add_Click({ $sync.ScanNow = $true; $ui.StatusText.Text = 'Scanning...' })
$ui.BtnPause.Add_Click({
    $sync.Paused = -not $sync.Paused
    $ui.BtnPause.Content = $(if ($sync.Paused) { 'Resume' } else { 'Pause' })
})
$ui.BtnLogs.Add_Click({
    $dir = Join-Path $here 'logs'
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    Start-Process explorer.exe "`"$dir`""
})
$ui.BtnAdmin.Add_Click({
    try { Start-Self -AsAdmin; $window.Close() } catch { }
})
$ui.BtnExport.Add_Click({
    $snap = $script:LastSnap
    if (-not $snap) { return }
    $dlg = New-Object Microsoft.Win32.SaveFileDialog
    $dlg.FileName = 'hvnc-report-{0:yyyy-MM-dd_HH-mm}.csv' -f (Get-Date)
    $dlg.Filter = 'CSV file (*.csv)|*.csv'
    if (-not $dlg.ShowDialog($window)) { return }
    $rows = foreach ($i in @(@($snap.Desktops) + @($snap.Connections) + @($snap.Processes))) {
        [pscustomobject]@{
            Category = $i.Category; Status = $i.LevelText; Program = $i.Process; PID = $i.PidText
            Direction = $i.Direction; Service = $i.ServiceText; Local = $i.Local; Remote = $i.Remote; RemoteHost = $i.RemoteHost
            SignedBy = $i.Signer; StartedBy = $i.Parent; Path = $i.Path; Why = $i.Summary
            AllReasons = ($i.Reasons -replace "`r`n", ' | '); CommandLine = $i.CommandLine
        }
    }
    $rows | Sort-Object { [Hvnc.Item]::Rank(($_.Status -replace 'SUSPICIOUS', 'Red' -replace 'UNKNOWN', 'Orange' -replace 'UNVERIFIED', 'Gray')) } |
        Export-Csv -LiteralPath $dlg.FileName -NoTypeInformation -Encoding UTF8
    $ui.StatusText.Text = 'Report saved: ' + $dlg.FileName
})

$ui.BtnOpen.Add_Click({
    $i = $script:Selected
    if ($i -and $i.Path -and (Test-Path -LiteralPath $i.Path)) { Start-Process explorer.exe "/select,`"$($i.Path)`"" }
})
$ui.BtnCopy.Add_Click({ if ($ui.DetailsBox.Text) { [Windows.Clipboard]::SetText($ui.DetailsBox.Text) } })
$ui.BtnVT.Add_Click({
    $i = $script:Selected
    if (-not ($i -and $i.Path)) { return }
    try {
        $hash = (Get-FileHash -LiteralPath $i.Path -Algorithm SHA256 -ErrorAction Stop).Hash
        Start-Process ('https://www.virustotal.com/gui/file/' + $hash)
    } catch { [Windows.MessageBox]::Show("Could not read the file:`n$($_.Exception.Message)", 'Anti-HVNC Monitor') | Out-Null }
})
$ui.BtnTrust.Add_Click({
    $i = $script:Selected
    if (-not ($i -and $i.Path)) { return }
    try {
        if ($ui.BtnTrust.Content -eq 'Remove trust') {
            Remove-HvncUserTrust $i.Path
            $ui.StatusText.Text = "Removed trust for $($i.Path)"
        } else {
            $msg = "Mark this file as trusted?`n`n$($i.Path)`n`nOnly do this for programs you recognise. Red findings (hidden desktop, injection, etc.) are still shown."
            if ([Windows.MessageBox]::Show($msg, 'Trust this program', 'YesNo', 'Question') -ne 'Yes') { return }
            Add-HvncUserTrust $i.Path
            $ui.StatusText.Text = "Trusted: $($i.Path)"
        }
        $sync.ScanNow = $true
    } catch { [Windows.MessageBox]::Show("Could not update the trust list:`n$($_.Exception.Message)", 'Anti-HVNC Monitor') | Out-Null }
})
$ui.BtnKill.Add_Click({
    $i = $script:Selected
    if (-not ($i -and $i.Pid -gt 4)) { return }
    $msg = "End process $($i.Process) (PID $($i.Pid))?`n`n$($i.Path)`n`nUnsaved work in that program will be lost. This does not remove malware from the disk - run a full antivirus scan as well."
    if ([Windows.MessageBox]::Show($msg, 'End process', 'YesNo', 'Warning') -ne 'Yes') { return }
    try { Stop-Process -Id $i.Pid -Force -ErrorAction Stop; $ui.StatusText.Text = "Ended $($i.Process) (PID $($i.Pid))"; $sync.ScanNow = $true }
    catch { [Windows.MessageBox]::Show("Could not end the process:`n$($_.Exception.Message)`n`nTry 'Restart as Administrator'.", 'Anti-HVNC Monitor') | Out-Null }
})

$window.Add_Closing({ $sync.Stop = $true; $timer.Stop() })

# Self-test: save a screenshot of the window after N seconds, then close
if ($SelfTestScreenshot) {
    $ui.Tabs.SelectedIndex = $SelfTestTab
    $shot =New-Object Windows.Threading.DispatcherTimer
    $shot.Interval = [TimeSpan]::FromSeconds([Math]::Max(1, $SelfTestSeconds))
    $shot.Add_Tick({
        $shot.Stop()
        try {
            $content = $window.Content
            $w = [int]$content.ActualWidth + 32; $h = [int]$content.ActualHeight + 32
            $bg = New-Object Windows.Media.DrawingVisual
            $dc = $bg.RenderOpen()
            $dc.DrawRectangle($window.Background, $null, (New-Object Windows.Rect 0, 0, $w, $h))
            $dc.DrawRectangle((New-Object Windows.Media.VisualBrush $content), $null, (New-Object Windows.Rect 16, 16, $content.ActualWidth, $content.ActualHeight))
            $dc.Close()
            $bmp = New-Object Windows.Media.Imaging.RenderTargetBitmap $w, $h, 96, 96, ([Windows.Media.PixelFormats]::Pbgra32)
            $bmp.Render($bg)
            $enc = New-Object Windows.Media.Imaging.PngBitmapEncoder
            $enc.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($bmp))
            $fs = [IO.File]::Create($SelfTestScreenshot); $enc.Save($fs); $fs.Close()
        } catch { Set-Content -LiteralPath ($SelfTestScreenshot + '.err.txt') -Value $_.ToString() }
        $window.Close()
    })
    $shot.Start()
}

[void]$window.ShowDialog()
$sync.Stop = $true
[void]$scanHandle.AsyncWaitHandle.WaitOne(5000)
try { $scanner.Dispose(); $rs.Close() } catch {}
