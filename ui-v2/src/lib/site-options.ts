/**
 * The choices of the site form: country, region and timezone.
 *
 * A site's country is stored as an ISO 3166-1 alpha-3 code, its region as
 * one of the named regions below and its timezone as an IANA zone name.
 * Offering them as lists keeps the stored values consistent: free text let
 * "US", "USA" and "United States" all name the same country, and let a
 * mistyped zone be saved.
 */

export interface SiteChoice {
  value: string;
  label: string;
}

export interface SiteChoiceGroup {
  label: string;
  options: SiteChoice[];
}


export const SITE_COUNTRY_GROUPS: SiteChoiceGroup[] = [
  {
    label: 'North America',
    options: [
      { value: 'USA', label: 'United States' },
      { value: 'CAN', label: 'Canada' },
      { value: 'MEX', label: 'Mexico' },
    ],
  },
  {
    label: 'Central America & Caribbean',
    options: [
      { value: 'CRI', label: 'Costa Rica' },
      { value: 'CUB', label: 'Cuba' },
      { value: 'DOM', label: 'Dominican Republic' },
      { value: 'GTM', label: 'Guatemala' },
      { value: 'HND', label: 'Honduras' },
      { value: 'JAM', label: 'Jamaica' },
      { value: 'NIC', label: 'Nicaragua' },
      { value: 'PAN', label: 'Panama' },
      { value: 'PRI', label: 'Puerto Rico' },
      { value: 'SLV', label: 'El Salvador' },
      { value: 'TTO', label: 'Trinidad and Tobago' },
    ],
  },
  {
    label: 'South America',
    options: [
      { value: 'ARG', label: 'Argentina' },
      { value: 'BOL', label: 'Bolivia' },
      { value: 'BRA', label: 'Brazil' },
      { value: 'CHL', label: 'Chile' },
      { value: 'COL', label: 'Colombia' },
      { value: 'ECU', label: 'Ecuador' },
      { value: 'GUY', label: 'Guyana' },
      { value: 'PER', label: 'Peru' },
      { value: 'PRY', label: 'Paraguay' },
      { value: 'SUR', label: 'Suriname' },
      { value: 'URY', label: 'Uruguay' },
      { value: 'VEN', label: 'Venezuela' },
    ],
  },
  {
    label: 'Western Europe',
    options: [
      { value: 'GBR', label: 'United Kingdom' },
      { value: 'IRL', label: 'Ireland' },
      { value: 'FRA', label: 'France' },
      { value: 'DEU', label: 'Germany' },
      { value: 'NLD', label: 'Netherlands' },
      { value: 'BEL', label: 'Belgium' },
      { value: 'LUX', label: 'Luxembourg' },
      { value: 'AUT', label: 'Austria' },
      { value: 'CHE', label: 'Switzerland' },
    ],
  },
  {
    label: 'Northern Europe',
    options: [
      { value: 'DNK', label: 'Denmark' },
      { value: 'FIN', label: 'Finland' },
      { value: 'ISL', label: 'Iceland' },
      { value: 'NOR', label: 'Norway' },
      { value: 'SWE', label: 'Sweden' },
    ],
  },
  {
    label: 'Southern Europe',
    options: [
      { value: 'ESP', label: 'Spain' },
      { value: 'PRT', label: 'Portugal' },
      { value: 'ITA', label: 'Italy' },
      { value: 'GRC', label: 'Greece' },
      { value: 'HRV', label: 'Croatia' },
      { value: 'SVN', label: 'Slovenia' },
      { value: 'MLT', label: 'Malta' },
      { value: 'CYP', label: 'Cyprus' },
    ],
  },
  {
    label: 'Eastern Europe',
    options: [
      { value: 'POL', label: 'Poland' },
      { value: 'CZE', label: 'Czech Republic' },
      { value: 'SVK', label: 'Slovakia' },
      { value: 'HUN', label: 'Hungary' },
      { value: 'ROU', label: 'Romania' },
      { value: 'BGR', label: 'Bulgaria' },
      { value: 'UKR', label: 'Ukraine' },
      { value: 'BLR', label: 'Belarus' },
      { value: 'MDA', label: 'Moldova' },
      { value: 'SRB', label: 'Serbia' },
      { value: 'BIH', label: 'Bosnia and Herzegovina' },
      { value: 'MNE', label: 'Montenegro' },
      { value: 'MKD', label: 'North Macedonia' },
      { value: 'ALB', label: 'Albania' },
      { value: 'EST', label: 'Estonia' },
      { value: 'LVA', label: 'Latvia' },
      { value: 'LTU', label: 'Lithuania' },
    ],
  },
  {
    label: 'Russia & Central Asia',
    options: [
      { value: 'RUS', label: 'Russia' },
      { value: 'KAZ', label: 'Kazakhstan' },
      { value: 'UZB', label: 'Uzbekistan' },
      { value: 'TKM', label: 'Turkmenistan' },
      { value: 'KGZ', label: 'Kyrgyzstan' },
      { value: 'TJK', label: 'Tajikistan' },
      { value: 'GEO', label: 'Georgia' },
      { value: 'ARM', label: 'Armenia' },
      { value: 'AZE', label: 'Azerbaijan' },
    ],
  },
  {
    label: 'Middle East',
    options: [
      { value: 'TUR', label: 'Turkey' },
      { value: 'ISR', label: 'Israel' },
      { value: 'SAU', label: 'Saudi Arabia' },
      { value: 'ARE', label: 'United Arab Emirates' },
      { value: 'QAT', label: 'Qatar' },
      { value: 'KWT', label: 'Kuwait' },
      { value: 'BHR', label: 'Bahrain' },
      { value: 'OMN', label: 'Oman' },
      { value: 'JOR', label: 'Jordan' },
      { value: 'LBN', label: 'Lebanon' },
      { value: 'IRQ', label: 'Iraq' },
      { value: 'IRN', label: 'Iran' },
      { value: 'YEM', label: 'Yemen' },
    ],
  },
  {
    label: 'South Asia',
    options: [
      { value: 'IND', label: 'India' },
      { value: 'PAK', label: 'Pakistan' },
      { value: 'BGD', label: 'Bangladesh' },
      { value: 'LKA', label: 'Sri Lanka' },
      { value: 'NPL', label: 'Nepal' },
      { value: 'MMR', label: 'Myanmar' },
      { value: 'AFG', label: 'Afghanistan' },
    ],
  },
  {
    label: 'East Asia',
    options: [
      { value: 'CHN', label: 'China' },
      { value: 'JPN', label: 'Japan' },
      { value: 'KOR', label: 'South Korea' },
      { value: 'PRK', label: 'North Korea' },
      { value: 'TWN', label: 'Taiwan' },
      { value: 'MNG', label: 'Mongolia' },
      { value: 'HKG', label: 'Hong Kong' },
      { value: 'MAC', label: 'Macau' },
    ],
  },
  {
    label: 'Southeast Asia',
    options: [
      { value: 'SGP', label: 'Singapore' },
      { value: 'MYS', label: 'Malaysia' },
      { value: 'IDN', label: 'Indonesia' },
      { value: 'THA', label: 'Thailand' },
      { value: 'VNM', label: 'Vietnam' },
      { value: 'PHL', label: 'Philippines' },
      { value: 'KHM', label: 'Cambodia' },
      { value: 'LAO', label: 'Laos' },
      { value: 'BRN', label: 'Brunei' },
    ],
  },
  {
    label: 'Oceania',
    options: [
      { value: 'AUS', label: 'Australia' },
      { value: 'NZL', label: 'New Zealand' },
      { value: 'FJI', label: 'Fiji' },
      { value: 'PNG', label: 'Papua New Guinea' },
      { value: 'WSM', label: 'Samoa' },
      { value: 'TON', label: 'Tonga' },
      { value: 'GUM', label: 'Guam' },
    ],
  },
  {
    label: 'North Africa',
    options: [
      { value: 'EGY', label: 'Egypt' },
      { value: 'LBY', label: 'Libya' },
      { value: 'TUN', label: 'Tunisia' },
      { value: 'DZA', label: 'Algeria' },
      { value: 'MAR', label: 'Morocco' },
    ],
  },
  {
    label: 'West Africa',
    options: [
      { value: 'NGA', label: 'Nigeria' },
      { value: 'GHA', label: 'Ghana' },
      { value: 'SEN', label: 'Senegal' },
      { value: 'CIV', label: 'Ivory Coast' },
      { value: 'CMR', label: 'Cameroon' },
      { value: 'MLI', label: 'Mali' },
      { value: 'BFA', label: 'Burkina Faso' },
      { value: 'NER', label: 'Niger' },
    ],
  },
  {
    label: 'East Africa',
    options: [
      { value: 'KEN', label: 'Kenya' },
      { value: 'ETH', label: 'Ethiopia' },
      { value: 'TZA', label: 'Tanzania' },
      { value: 'UGA', label: 'Uganda' },
      { value: 'RWA', label: 'Rwanda' },
      { value: 'SDN', label: 'Sudan' },
      { value: 'SSD', label: 'South Sudan' },
      { value: 'SOM', label: 'Somalia' },
      { value: 'ERI', label: 'Eritrea' },
      { value: 'DJI', label: 'Djibouti' },
      { value: 'MUS', label: 'Mauritius' },
    ],
  },
  {
    label: 'Southern Africa',
    options: [
      { value: 'ZAF', label: 'South Africa' },
      { value: 'ZWE', label: 'Zimbabwe' },
      { value: 'ZMB', label: 'Zambia' },
      { value: 'MOZ', label: 'Mozambique' },
      { value: 'BWA', label: 'Botswana' },
      { value: 'NAM', label: 'Namibia' },
      { value: 'AGO', label: 'Angola' },
      { value: 'MWI', label: 'Malawi' },
      { value: 'MDG', label: 'Madagascar' },
    ],
  },
  {
    label: 'Central Africa',
    options: [
      { value: 'COD', label: 'DR Congo' },
      { value: 'COG', label: 'Congo' },
      { value: 'GAB', label: 'Gabon' },
      { value: 'TCD', label: 'Chad' },
      { value: 'CAF', label: 'Central African Republic' },
    ],
  },
  {
    label: 'Other',
    options: [
      { value: 'OTHER', label: 'Other' },
    ],
  },
];

export const SITE_REGION_GROUPS: SiteChoiceGroup[] = [
  {
    label: 'Americas',
    options: [
      { value: 'US-East', label: 'US East' },
      { value: 'US-Central', label: 'US Central' },
      { value: 'US-West', label: 'US West' },
      { value: 'Canada', label: 'Canada' },
      { value: 'LATAM', label: 'Latin America (All)' },
      { value: 'LATAM-North', label: 'Latin America North (Mexico/Central America/Caribbean)' },
      { value: 'LATAM-South', label: 'Latin America South' },
    ],
  },
  {
    label: 'Europe',
    options: [
      { value: 'EU-West', label: 'EU West (UK/Ireland/France/Benelux)' },
      { value: 'EU-Central', label: 'EU Central (DACH/Poland/Czech)' },
      { value: 'EU-North', label: 'EU North (Nordics/Baltics)' },
      { value: 'EU-South', label: 'EU South (Iberia/Italy/Greece)' },
      { value: 'EU-East', label: 'EU East (Romania/Bulgaria/Balkans)' },
    ],
  },
  {
    label: 'Middle East & Africa',
    options: [
      { value: 'MEA-Gulf', label: 'Middle East Gulf (UAE/Saudi/Qatar)' },
      { value: 'MEA-Levant', label: 'Middle East Levant (Turkey/Israel/Jordan)' },
      { value: 'Africa-North', label: 'North Africa' },
      { value: 'Africa-West', label: 'West Africa' },
      { value: 'Africa-East', label: 'East Africa' },
      { value: 'Africa-South', label: 'Southern Africa' },
    ],
  },
  {
    label: 'Asia Pacific',
    options: [
      { value: 'APAC', label: 'Asia Pacific (All)' },
      { value: 'APAC-East', label: 'East Asia (China/Japan/Korea)' },
      { value: 'APAC-SE', label: 'Southeast Asia (Singapore/Thailand/Indonesia)' },
      { value: 'APAC-South', label: 'South Asia (India/Pakistan/Bangladesh)' },
      { value: 'APAC-ANZ', label: 'Australia & New Zealand' },
      { value: 'APAC-Pacific', label: 'Pacific Islands' },
    ],
  },
  {
    label: 'Russia & CIS',
    options: [
      { value: 'CIS-West', label: 'Russia West / CIS West' },
      { value: 'CIS-East', label: 'Russia East / Central Asia' },
    ],
  },
  {
    label: 'Other',
    options: [
      { value: 'OTHER', label: 'Other' },
    ],
  },
];

export const SITE_TIMEZONE_GROUPS: SiteChoiceGroup[] = [
  {
    label: 'UTC',
    options: [
      { value: 'UTC', label: 'UTC (Coordinated Universal Time)' },
    ],
  },
  {
    label: 'Americas - North',
    options: [
      { value: 'America/St_Johns', label: 'Newfoundland (UTC-3:30)' },
      { value: 'America/Halifax', label: 'Atlantic Time (UTC-4)' },
      { value: 'America/New_York', label: 'Eastern Time (UTC-5)' },
      { value: 'America/Chicago', label: 'Central Time (UTC-6)' },
      { value: 'America/Denver', label: 'Mountain Time (UTC-7)' },
      { value: 'America/Los_Angeles', label: 'Pacific Time (UTC-8)' },
      { value: 'America/Anchorage', label: 'Alaska (UTC-9)' },
      { value: 'Pacific/Honolulu', label: 'Hawaii (UTC-10)' },
      { value: 'America/Toronto', label: 'Toronto (UTC-5)' },
      { value: 'America/Vancouver', label: 'Vancouver (UTC-8)' },
      { value: 'America/Winnipeg', label: 'Winnipeg (UTC-6)' },
      { value: 'America/Edmonton', label: 'Edmonton (UTC-7)' },
      { value: 'America/Mexico_City', label: 'Mexico City (UTC-6)' },
      { value: 'America/Tijuana', label: 'Tijuana (UTC-8)' },
    ],
  },
  {
    label: 'Americas - Central & Caribbean',
    options: [
      { value: 'America/Panama', label: 'Panama (UTC-5)' },
      { value: 'America/Costa_Rica', label: 'Costa Rica (UTC-6)' },
      { value: 'America/Havana', label: 'Havana (UTC-5)' },
      { value: 'America/Jamaica', label: 'Jamaica (UTC-5)' },
      { value: 'America/Puerto_Rico', label: 'Puerto Rico (UTC-4)' },
      { value: 'America/Guatemala', label: 'Guatemala (UTC-6)' },
    ],
  },
  {
    label: 'Americas - South',
    options: [
      { value: 'America/Bogota', label: 'Bogota (UTC-5)' },
      { value: 'America/Lima', label: 'Lima (UTC-5)' },
      { value: 'America/Caracas', label: 'Caracas (UTC-4)' },
      { value: 'America/Guyana', label: 'Guyana (UTC-4)' },
      { value: 'America/La_Paz', label: 'La Paz (UTC-4)' },
      { value: 'America/Santiago', label: 'Santiago (UTC-4)' },
      { value: 'America/Sao_Paulo', label: 'Sao Paulo (UTC-3)' },
      { value: 'America/Argentina/Buenos_Aires', label: 'Buenos Aires (UTC-3)' },
      { value: 'America/Montevideo', label: 'Montevideo (UTC-3)' },
      { value: 'America/Asuncion', label: 'Asuncion (UTC-4)' },
    ],
  },
  {
    label: 'Europe - Western',
    options: [
      { value: 'Atlantic/Reykjavik', label: 'Reykjavik (UTC+0)' },
      { value: 'Europe/London', label: 'London (UTC+0/+1)' },
      { value: 'Europe/Dublin', label: 'Dublin (UTC+0/+1)' },
      { value: 'Europe/Lisbon', label: 'Lisbon (UTC+0/+1)' },
      { value: 'Europe/Paris', label: 'Paris (UTC+1/+2)' },
      { value: 'Europe/Brussels', label: 'Brussels (UTC+1/+2)' },
      { value: 'Europe/Amsterdam', label: 'Amsterdam (UTC+1/+2)' },
      { value: 'Europe/Luxembourg', label: 'Luxembourg (UTC+1/+2)' },
    ],
  },
  {
    label: 'Europe - Central',
    options: [
      { value: 'Europe/Berlin', label: 'Berlin (UTC+1/+2)' },
      { value: 'Europe/Zurich', label: 'Zurich (UTC+1/+2)' },
      { value: 'Europe/Vienna', label: 'Vienna (UTC+1/+2)' },
      { value: 'Europe/Prague', label: 'Prague (UTC+1/+2)' },
      { value: 'Europe/Warsaw', label: 'Warsaw (UTC+1/+2)' },
      { value: 'Europe/Budapest', label: 'Budapest (UTC+1/+2)' },
      { value: 'Europe/Rome', label: 'Rome (UTC+1/+2)' },
      { value: 'Europe/Madrid', label: 'Madrid (UTC+1/+2)' },
    ],
  },
  {
    label: 'Europe - Northern',
    options: [
      { value: 'Europe/Stockholm', label: 'Stockholm (UTC+1/+2)' },
      { value: 'Europe/Oslo', label: 'Oslo (UTC+1/+2)' },
      { value: 'Europe/Copenhagen', label: 'Copenhagen (UTC+1/+2)' },
      { value: 'Europe/Helsinki', label: 'Helsinki (UTC+2/+3)' },
    ],
  },
  {
    label: 'Europe - Eastern',
    options: [
      { value: 'Europe/Athens', label: 'Athens (UTC+2/+3)' },
      { value: 'Europe/Bucharest', label: 'Bucharest (UTC+2/+3)' },
      { value: 'Europe/Sofia', label: 'Sofia (UTC+2/+3)' },
      { value: 'Europe/Kyiv', label: 'Kyiv (UTC+2/+3)' },
      { value: 'Europe/Vilnius', label: 'Vilnius (UTC+2/+3)' },
      { value: 'Europe/Riga', label: 'Riga (UTC+2/+3)' },
      { value: 'Europe/Tallinn', label: 'Tallinn (UTC+2/+3)' },
      { value: 'Europe/Chisinau', label: 'Chisinau (UTC+2/+3)' },
      { value: 'Europe/Minsk', label: 'Minsk (UTC+3)' },
      { value: 'Europe/Moscow', label: 'Moscow (UTC+3)' },
      { value: 'Europe/Istanbul', label: 'Istanbul (UTC+3)' },
    ],
  },
  {
    label: 'Middle East',
    options: [
      { value: 'Asia/Jerusalem', label: 'Jerusalem (UTC+2/+3)' },
      { value: 'Asia/Beirut', label: 'Beirut (UTC+2/+3)' },
      { value: 'Asia/Amman', label: 'Amman (UTC+3)' },
      { value: 'Asia/Baghdad', label: 'Baghdad (UTC+3)' },
      { value: 'Asia/Riyadh', label: 'Riyadh (UTC+3)' },
      { value: 'Asia/Qatar', label: 'Qatar (UTC+3)' },
      { value: 'Asia/Dubai', label: 'Dubai (UTC+4)' },
      { value: 'Asia/Muscat', label: 'Muscat (UTC+4)' },
      { value: 'Asia/Tehran', label: 'Tehran (UTC+3:30)' },
    ],
  },
  {
    label: 'Africa',
    options: [
      { value: 'Africa/Casablanca', label: 'Casablanca (UTC+0/+1)' },
      { value: 'Africa/Algiers', label: 'Algiers (UTC+1)' },
      { value: 'Africa/Tunis', label: 'Tunis (UTC+1)' },
      { value: 'Africa/Cairo', label: 'Cairo (UTC+2)' },
      { value: 'Africa/Johannesburg', label: 'Johannesburg (UTC+2)' },
      { value: 'Africa/Harare', label: 'Harare (UTC+2)' },
      { value: 'Africa/Nairobi', label: 'Nairobi (UTC+3)' },
      { value: 'Africa/Dar_es_Salaam', label: 'Dar es Salaam (UTC+3)' },
      { value: 'Africa/Addis_Ababa', label: 'Addis Ababa (UTC+3)' },
      { value: 'Africa/Lagos', label: 'Lagos (UTC+1)' },
      { value: 'Africa/Accra', label: 'Accra (UTC+0)' },
      { value: 'Africa/Dakar', label: 'Dakar (UTC+0)' },
      { value: 'Africa/Abidjan', label: 'Abidjan (UTC+0)' },
      { value: 'Africa/Khartoum', label: 'Khartoum (UTC+2)' },
      { value: 'Indian/Mauritius', label: 'Mauritius (UTC+4)' },
      { value: 'Indian/Antananarivo', label: 'Antananarivo (UTC+3)' },
    ],
  },
  {
    label: 'South Asia',
    options: [
      { value: 'Asia/Karachi', label: 'Karachi (UTC+5)' },
      { value: 'Asia/Kolkata', label: 'India / Kolkata (UTC+5:30)' },
      { value: 'Asia/Colombo', label: 'Colombo (UTC+5:30)' },
      { value: 'Asia/Kathmandu', label: 'Kathmandu (UTC+5:45)' },
      { value: 'Asia/Dhaka', label: 'Dhaka (UTC+6)' },
      { value: 'Asia/Yangon', label: 'Yangon (UTC+6:30)' },
    ],
  },
  {
    label: 'Central Asia & Russia',
    options: [
      { value: 'Asia/Kabul', label: 'Kabul (UTC+4:30)' },
      { value: 'Asia/Tashkent', label: 'Tashkent (UTC+5)' },
      { value: 'Asia/Almaty', label: 'Almaty (UTC+6)' },
      { value: 'Asia/Tbilisi', label: 'Tbilisi (UTC+4)' },
      { value: 'Asia/Yerevan', label: 'Yerevan (UTC+4)' },
      { value: 'Asia/Baku', label: 'Baku (UTC+4)' },
      { value: 'Asia/Yekaterinburg', label: 'Yekaterinburg (UTC+5)' },
      { value: 'Asia/Novosibirsk', label: 'Novosibirsk (UTC+7)' },
      { value: 'Asia/Krasnoyarsk', label: 'Krasnoyarsk (UTC+7)' },
      { value: 'Asia/Irkutsk', label: 'Irkutsk (UTC+8)' },
      { value: 'Asia/Vladivostok', label: 'Vladivostok (UTC+10)' },
      { value: 'Asia/Kamchatka', label: 'Kamchatka (UTC+12)' },
    ],
  },
  {
    label: 'East Asia',
    options: [
      { value: 'Asia/Shanghai', label: 'Shanghai / Beijing (UTC+8)' },
      { value: 'Asia/Hong_Kong', label: 'Hong Kong (UTC+8)' },
      { value: 'Asia/Macau', label: 'Macau (UTC+8)' },
      { value: 'Asia/Taipei', label: 'Taipei (UTC+8)' },
      { value: 'Asia/Tokyo', label: 'Tokyo (UTC+9)' },
      { value: 'Asia/Seoul', label: 'Seoul (UTC+9)' },
      { value: 'Asia/Ulaanbaatar', label: 'Ulaanbaatar (UTC+8)' },
    ],
  },
  {
    label: 'Southeast Asia',
    options: [
      { value: 'Asia/Singapore', label: 'Singapore (UTC+8)' },
      { value: 'Asia/Kuala_Lumpur', label: 'Kuala Lumpur (UTC+8)' },
      { value: 'Asia/Jakarta', label: 'Jakarta (UTC+7)' },
      { value: 'Asia/Makassar', label: 'Makassar (UTC+8)' },
      { value: 'Asia/Bangkok', label: 'Bangkok (UTC+7)' },
      { value: 'Asia/Ho_Chi_Minh', label: 'Ho Chi Minh (UTC+7)' },
      { value: 'Asia/Manila', label: 'Manila (UTC+8)' },
      { value: 'Asia/Phnom_Penh', label: 'Phnom Penh (UTC+7)' },
      { value: 'Asia/Brunei', label: 'Brunei (UTC+8)' },
    ],
  },
  {
    label: 'Oceania',
    options: [
      { value: 'Australia/Perth', label: 'Perth (UTC+8)' },
      { value: 'Australia/Adelaide', label: 'Adelaide (UTC+9:30/+10:30)' },
      { value: 'Australia/Darwin', label: 'Darwin (UTC+9:30)' },
      { value: 'Australia/Brisbane', label: 'Brisbane (UTC+10)' },
      { value: 'Australia/Sydney', label: 'Sydney (UTC+10/+11)' },
      { value: 'Australia/Melbourne', label: 'Melbourne (UTC+10/+11)' },
      { value: 'Australia/Hobart', label: 'Hobart (UTC+10/+11)' },
      { value: 'Pacific/Auckland', label: 'Auckland (UTC+12/+13)' },
      { value: 'Pacific/Fiji', label: 'Fiji (UTC+12/+13)' },
      { value: 'Pacific/Port_Moresby', label: 'Port Moresby (UTC+10)' },
      { value: 'Pacific/Guam', label: 'Guam (UTC+10)' },
      { value: 'Pacific/Apia', label: 'Apia (UTC+13)' },
      { value: 'Pacific/Tongatapu', label: 'Tongatapu (UTC+13)' },
    ],
  },
];

/** True when `value` is one of the offered choices. */
export function isKnownSiteChoice(groups: SiteChoiceGroup[], value: string): boolean {
  return groups.some((group) => group.options.some((option) => option.value === value));
}

/**
 * The stored value as an extra choice, when the list does not hold it.
 *
 * A site saved before the lists existed (or through the API) may hold a
 * value no list offers. A select that cannot draw its value shows its first
 * option instead, and the next save would silently replace the stored value
 * with it — so the stored value is offered as its own entry and kept.
 */
export function unlistedSiteChoice(
  groups: SiteChoiceGroup[],
  value: string | null | undefined,
): SiteChoice | null {
  const current = (value ?? '').trim();
  if (!current || isKnownSiteChoice(groups, current)) return null;
  return { value: current, label: `${current} (current value)` };
}
