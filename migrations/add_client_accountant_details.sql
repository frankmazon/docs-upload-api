-- Run on the application database before releasing the liquidator referral form.
IF COL_LENGTH('dbo.Clients', 'AccountantName') IS NULL
    ALTER TABLE dbo.Clients ADD AccountantName nvarchar(200) NULL;

IF COL_LENGTH('dbo.Clients', 'AccountantEmail') IS NULL
    ALTER TABLE dbo.Clients ADD AccountantEmail nvarchar(254) NULL;

IF COL_LENGTH('dbo.Clients', 'AccountantPhone') IS NULL
    ALTER TABLE dbo.Clients ADD AccountantPhone varchar(16) NULL;
